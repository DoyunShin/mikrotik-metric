import os
import ssl
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from unittest.mock import Mock, patch

from src import clickhouse, collector
from src.config import load_settings
from src.geoip import GeoIP
from src.mikrotik import create_client, native, rest
from tests.test_native import make_socket


CONNECTION = {
    "src-address": "10.0.0.1:1234",
    "dst-address": "1.1.1.1",
    "dst-port": "443",
    "reply-src-address": "1.1.1.1:443",
    "reply-dst-address": "10.0.0.1:1234",
    "orig-bytes": "10",
    "repl-bytes": "20",
    "timeout": "1h2m3s",
}


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.errors = self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(redirect_stdout(StringIO()))
        with patch.dict(os.environ, {}, clear=True), patch("src.config._load_dotenv"):
            self.settings = load_settings()
        self.client = self.enterContext(patch.object(clickhouse, "Client")).return_value
        session = self.enterContext(patch.object(rest.requests, "Session")).return_value
        self.router = create_client(self.settings)
        self.addCleanup(self.router.close)
        self.response = session.get.return_value
        self.geoip = GeoIP(self.settings.geoip_db_dir, self.settings.user_agent)
        self.geoip.city_reader = Mock()
        self.geoip.city_reader.lookup.return_value = None

    def test_batch(self) -> None:
        invalid = dict(CONNECTION, **{"orig-bytes": ""})
        for batch, count in [
            ([CONNECTION, CONNECTION], 4),
            ([CONNECTION, invalid, CONNECTION], 4),
            ([invalid] * 3, 0),
            ([], 0),
        ]:
            with self.subTest(count=count, size=len(batch)):
                self.response.json.return_value = batch
                self.client.reset_mock()
                collector.collect_and_push_metrics(self.settings, self.geoip, self.router)
                if count:
                    self.client.execute.assert_called_once()
                    rows = self.client.execute.call_args.args[1]
                    self.assertEqual(len(rows), count)
                    self.assertEqual([row[7] for row in rows], [10, 20, 10, 20])
                    self.assertEqual(rows[0][3:6], (1234, "1.1.1.1", 443))
                    self.assertEqual(rows[1][13], 3723)
                else:
                    self.client.execute.assert_not_called()
        self.assertIn("Skipped 3 invalid connections", self.errors.getvalue())

    def test_invalid_fields_do_not_break_adjacent_records(self) -> None:
        for field, value in [
            ("reply-dst-address", "unknown"), ("src-address", "10.0.0.1:bad"),
            ("dst-port", "65536"), ("timeout", "1:bad"), ("protocol", None),
            ("orig-packets", -1), ("repl-rate", 2**64), ("orig-bytes", None),
        ]:
            with self.subTest(field=field):
                self.client.reset_mock()
                self.response.json.return_value = [dict(CONNECTION, **{field: value}), CONNECTION]
                collector.collect_and_push_metrics(self.settings, self.geoip, self.router)
                self.assertEqual(len(self.client.execute.call_args.args[1]), 2)

    def test_insert_failure_is_reported(self) -> None:
        self.response.json.return_value = [CONNECTION]
        self.client.execute.side_effect = RuntimeError("insert failed")
        collector.collect_and_push_metrics(self.settings, self.geoip, self.router)
        self.assertIn("insert failed", self.errors.getvalue())
        self.assertNotIn("Skipped", self.errors.getvalue())

    def test_reader_failure_is_reported(self) -> None:
        self.response.json.return_value = [CONNECTION]
        self.geoip.city_reader.lookup.side_effect = RuntimeError("reader failure")
        collector.collect_and_push_metrics(self.settings, self.geoip, self.router)
        self.client.execute.assert_not_called()
        self.assertIn("reader failure", self.errors.getvalue())

    def test_native_reconnect_matches_rest_without_partial_rows(self) -> None:
        self.response.json.return_value = [CONNECTION]
        settings = replace(self.settings, api_mode="api", api_port=8728)
        client = create_client(settings)
        self.addCleanup(client.close)
        properties = tuple(f"={key}={value}" for key, value in CONNECTION.items())
        partial = make_socket(("!done",), ("!re", *properties))
        complete = make_socket(("!done",), ("!re", *properties), ("!done",))
        with patch.object(collector, "datetime"), patch.object(collector.time, "sleep"):
            collector.collect_and_push_metrics(self.settings, self.geoip, self.router)
            self.router.session.get.assert_called_once_with(
                "https://192.168.90.1/rest/ip/firewall/connection", verify=False, timeout=30
            )
            expected = self.client.execute.call_args
            self.client.reset_mock()
            with patch.object(native.socket, "create_connection", side_effect=[partial, complete]) as connect:
                collector.collect_and_push_metrics(settings, self.geoip, client)
        self.assertEqual(connect.call_count, 2)
        self.client.execute.assert_called_once()
        self.assertEqual(self.client.execute.call_args, expected)

    def test_rest_authentication_failure_is_not_retried(self) -> None:
        self.response.raise_for_status.side_effect = rest.requests.HTTPError("401 Unauthorized")
        collector.collect_and_push_metrics(self.settings, self.geoip, self.router)
        self.router.session.get.assert_called_once()
        self.client.execute.assert_not_called()
        self.assertIn("401 Unauthorized", self.errors.getvalue())

    def test_only_transport_failures_retry_once(self) -> None:
        for error, attempts in [(ConnectionError(), 2), (ssl.SSLCertVerificationError(), 1), (native.NativeError(), 1)]:
            with self.subTest(error=type(error)), patch.object(collector.time, "sleep"):
                client = Mock()
                client.fetch_connections.side_effect = error
                collector.collect_and_push_metrics(self.settings, self.geoip, client)
                self.assertEqual(client.fetch_connections.call_count, attempts)
                self.client.execute.assert_not_called()
