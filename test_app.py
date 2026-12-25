import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch

import app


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


class ConfigurationTests(unittest.TestCase):
    def test_environment_overrides_dotenv(self) -> None:
        with TemporaryDirectory() as directory:
            Path(directory, ".env").write_text(
                "CLICKHOUSE_HOST=localhost\nCLICKHOUSE_PORT=9010\n", encoding="utf-8"
            )
            env = os.environ.copy()
            env["CLICKHOUSE_HOST"] = "clickhouse"
            env.pop("CLICKHOUSE_PORT", None)
            env["PYTHONPATH"] = os.pathsep.join(map(os.path.abspath, sys.path))
            result = subprocess.run(
                [sys.executable, "-c", "import app; print(app.CLICKHOUSE_HOST, app.CLICKHOUSE_PORT)"],
                cwd=directory, env=env, check=True, capture_output=True, text=True,
            )
            self.assertEqual(result.stdout.strip(), "clickhouse 9010")


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.errors = self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(redirect_stdout(StringIO()))
        self.client = self.enterContext(patch.object(app, "Client")).return_value
        session = self.enterContext(patch.object(app.requests, "Session")).return_value
        self.response = session.get.return_value
        self.enterContext(patch.object(app, "country_reader", Mock()))
        self.enterContext(patch.object(app, "city_reader", Mock()))
        app.city_reader.city.side_effect = app.AddressNotFoundError("No match")
        app.get_geo_info_from_ip.cache_clear()
        self.addCleanup(app.get_geo_info_from_ip.cache_clear)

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
                app.collect_and_push_metrics()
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
                app.collect_and_push_metrics()
                self.assertEqual(len(self.client.execute.call_args.args[1]), 2)

    def test_insert_failure_is_reported(self) -> None:
        self.response.json.return_value = [CONNECTION]
        self.client.execute.side_effect = RuntimeError("insert failed")
        app.collect_and_push_metrics()
        self.assertIn("insert failed", self.errors.getvalue())
        self.assertNotIn("Skipped", self.errors.getvalue())

    def test_initialization_failure_stops_collection(self) -> None:
        for failure in ("load_geoip_db", "update_asn"):
            with self.subTest(failure=failure), patch.object(app.roul.thread, "start") as start, \
                    patch.object(app, "load_geoip_db"), patch.object(app, "update_asn"):
                getattr(app, failure).side_effect = RuntimeError("unavailable")
                with self.assertRaisesRegex(SystemExit, "unavailable"):
                    app.main()
                start.assert_not_called()

    def test_reader_failure_is_reported(self) -> None:
        self.response.json.return_value = [CONNECTION]
        app.city_reader.city.side_effect = RuntimeError("reader failure")
        app.collect_and_push_metrics()
        self.client.execute.assert_not_called()
        self.assertIn("reader failure", self.errors.getvalue())

    def test_geoip_refresh(self) -> None:
        old = app.country_reader, app.city_reader
        app.get_geo_info_from_ip("1.1.1.1")
        partial = Mock()
        with patch.object(app.geoip2.database, "Reader", side_effect=[partial, OSError()]):
            with self.assertRaises(OSError):
                app.load_geoip_db()
        partial.close.assert_called_once()
        self.assertEqual((app.country_reader, app.city_reader), old)
        self.assertEqual(app.get_geo_info_from_ip.cache_info().currsize, 1)
        with patch.object(app.geoip2.database, "Reader", side_effect=[Mock(), Mock()]):
            app.load_geoip_db()
        for reader in old:
            reader.close.assert_called_once()
        self.assertEqual(app.get_geo_info_from_ip.cache_info().currsize, 0)

    def test_asn_refresh(self) -> None:
        ip = "1.1.1.1"
        self.enterContext(patch.object(app, "asn_names", {}))
        self.enterContext(patch.object(app, "asn_table", app.asn_table))
        self.enterContext(patch.object(app.roul.asn, "update"))
        table = app.roul.ip.radix.RadixTree(bit_length=32)
        self.enterContext(patch.object(app.roul.asn, "TABLE_IPV4", table))
        self.enterContext(patch.object(app.roul.asn, "ASNS", {123: "Example"}))
        self.assertEqual(app.get_geo_info_from_ip(ip)["asn"], 0)
        table.add("1.1.1.0/24", 123)
        app.update_asn()
        self.assertEqual(app.get_geo_info_from_ip(ip)["asn"], 123)
        previous = (app.roul.asn.TABLE_IPV6, app.roul.asn.UPDATED_AT)

        def publish_empty_data() -> None:
            app.roul.asn.ASNS = {}
            app.roul.asn.TABLE_IPV4 = app.roul.ip.radix.RadixTree(bit_length=32)
            app.roul.asn.TABLE_IPV6 = None
            app.roul.asn.UPDATED_AT = 42

        app.roul.asn.update.side_effect = publish_empty_data
        with self.assertRaises(RuntimeError):
            app.update_asn()
        self.assertIs(app.roul.asn.TABLE_IPV4, table)
        self.assertEqual(app.roul.asn.ASNS, {123: "Example"})
        self.assertEqual((app.roul.asn.TABLE_IPV6, app.roul.asn.UPDATED_AT), previous)
        self.assertEqual(app.get_geo_info_from_ip.cache_info().currsize, 1)
        self.assertEqual(app.get_geo_info_from_ip("1.1.1.2")["asn"], 123)
