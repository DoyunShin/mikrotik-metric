import ipaddress
import unittest
import uuid
from datetime import datetime
from unittest.mock import Mock, patch

from src.config import load_settings
from src.records import ConnectionRecord, ConnectionSnapshot, IPMetadataRecord, InvalidConnection, MetricRecord, build_snapshot
from src.storage import StorageCache, StoreResult, _load_connections, store_snapshots


CONNECTION = {
    ".id": "*123",
    "src-address": "10.0.0.1:1234",
    "dst-address": "1.1.1.1:443",
    "reply-src-address": "1.1.1.1:443",
    "reply-dst-address": "10.0.0.1:1234",
    "protocol": "tcp",
    "orig-bytes": "10",
    "orig-packets": "2",
    "repl-bytes": "20",
    "repl-packets": "3",
    "timeout": "1m",
}


def create_snapshot(number: int = 1, asn: int = 64500) -> ConnectionSnapshot:
    connection_id = uuid.UUID(int=number)
    connection = ConnectionRecord(
        connection_id, f"*{number}", "10.0.0.1", 1234, "1.1.1.1", 443,
        "1.1.1.1", 443, "10.0.0.1", 1234, "tcp", 0,
    )
    metric = MetricRecord(datetime(2026, 1, 2, 3, 4, 5, 123456), connection_id, 10, 10, 2, 0, 0, 0, 20, 3, 0, 0, 0, "established", 60)
    metadata = (
        IPMetadataRecord("10.0.0.1", metric.current_time, asn, "Example", "KR", "South Korea", "Daejeon", 36123, 127123),
        IPMetadataRecord("1.1.1.1", metric.current_time, 13335, "Cloudflare", "AU", "Australia", "", 0, 0),
    )
    return ConnectionSnapshot(connection, metric, metadata)


class RecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.geoip = Mock()
        self.geoip.lookup_addresses.return_value = tuple({
            "asn": 0, "asn_name": "", "country": "", "country_name": "",
            "city": "", "latitude": 0, "longitude": 0,
        } for _ in range(4))

    def test_snapshot_matches_physical_column_order(self) -> None:
        observed_at = datetime(2026, 1, 2, 3, 4, 5, 123456)
        snapshot = build_snapshot(CONNECTION, observed_at, 10, self.geoip)
        self.assertEqual(len(snapshot.connection.as_tuple()), 12)
        self.assertEqual(snapshot.connection.as_tuple()[1:], (
            "*123", "10.0.0.1", 1234, "1.1.1.1", 443,
            "1.1.1.1", 443, "10.0.0.1", 1234, "tcp", 0,
        ))
        self.assertEqual(snapshot.metric.as_tuple(), (
            observed_at, snapshot.connection.connection_id, 10, 10, 2, 0, 0, 0,
            20, 3, 0, 0, 0, "unknown", 60,
        ))
        self.assertEqual([record.ip for record in snapshot.metadata], ["10.0.0.1", "1.1.1.1", "1.1.1.1", "10.0.0.1"])

    def test_uuid_is_deterministic_and_uses_all_identity_fields(self) -> None:
        original = build_snapshot(CONNECTION, datetime.now(), 10, self.geoip).connection.connection_id
        lower_case = build_snapshot(dict(CONNECTION, protocol="TCP"), datetime.now(), 10, self.geoip).connection.connection_id
        changed_port = build_snapshot(dict(CONNECTION, **{"reply-dst-address": "10.0.0.1:1235"}), datetime.now(), 10, self.geoip).connection.connection_id
        self.assertEqual(original, lower_case)
        self.assertNotEqual(original, changed_port)

    def test_explicit_null_protocol_is_invalid(self) -> None:
        with self.assertRaises(InvalidConnection):
            build_snapshot(dict(CONNECTION, protocol=None), datetime.now(), 10, self.geoip)


class StorageTests(unittest.TestCase):
    def setUp(self) -> None:
        with patch.dict("os.environ", {}, clear=True), patch("src.config._load_dotenv"):
            self.settings = load_settings()
        self.client = Mock()
        self.client.execute.return_value = []
        self.client_context = patch("src.storage.create_client", return_value=self.client)
        self.client_context.start()
        self.addCleanup(self.client_context.stop)

    def insert_tables(self) -> list[str]:
        return [call.args[0].split()[2] for call in self.client.execute.call_args_list if call.args[0].startswith("INSERT")]

    def test_repeated_snapshot_writes_only_the_metric_again(self) -> None:
        snapshot = create_snapshot()
        cache = StorageCache()
        first = store_snapshots(self.settings, [snapshot], cache)
        self.assertEqual(first, StoreResult(1, 1, 2))
        self.assertEqual(self.insert_tables(), ["connections", "ip_metadata", "connection_metrics"])

        self.client.reset_mock()
        second = store_snapshots(self.settings, [snapshot], cache)
        self.assertEqual(second, StoreResult(1, 0, 0))
        self.assertEqual(self.insert_tables(), ["connection_metrics"])

    def test_restart_loads_existing_dimensions_without_reinserting(self) -> None:
        snapshot = create_snapshot()
        metadata_values = {record.ip: record.values() for record in snapshot.metadata}

        def execute(query: str, *args: object, **kwargs: object) -> list[tuple]:
            if query.startswith("SELECT connection_id"):
                return [(str(snapshot.connection.connection_id),)]
            if query.startswith("SELECT ip"):
                return [(ipaddress.IPv4Address(ip), *values) for ip, values in metadata_values.items()]
            return []

        self.client.execute.side_effect = execute
        result = store_snapshots(self.settings, [snapshot], StorageCache())
        self.assertEqual(result, StoreResult(1, 0, 0))
        self.assertEqual(self.insert_tables(), ["connection_metrics"])

    def test_ambiguous_metadata_failure_invalidates_changed_address(self) -> None:
        original = create_snapshot(asn=64500)
        changed = create_snapshot(asn=64501)
        cache = StorageCache()
        store_snapshots(self.settings, [original], cache)
        self.client.reset_mock()

        def execute(query: str, *args: object, **kwargs: object) -> list[tuple]:
            if query.startswith("INSERT INTO ip_metadata"):
                raise TimeoutError("result unknown")
            return []

        self.client.execute.side_effect = execute
        with self.assertRaises(TimeoutError):
            store_snapshots(self.settings, [changed], cache)
        self.assertNotIn("10.0.0.1", cache.metadata)
        self.assertIn("1.1.1.1", cache.metadata)

    def test_cache_eviction_does_not_reinsert_confirmed_batch_rows(self) -> None:
        snapshots = [create_snapshot(1), create_snapshot(2)]

        def execute(query: str, *args: object, **kwargs: object) -> list[tuple]:
            if query.startswith("SELECT connection_id"):
                return [(snapshot.connection.connection_id,) for snapshot in snapshots]
            if query.startswith("SELECT ip"):
                rows = {record.ip: record.values() for snapshot in snapshots for record in snapshot.metadata}
                return [(ip, *values) for ip, values in rows.items()]
            return []

        self.client.execute.side_effect = execute
        result = store_snapshots(self.settings, snapshots, StorageCache(max_connections=1, max_addresses=1))
        self.assertEqual(result, StoreResult(2, 0, 0))
        self.assertEqual(self.insert_tables(), ["connection_metrics"])

    def test_connection_lookup_uses_bounded_external_tables(self) -> None:
        ids = [uuid.uuid4() for _ in range(5001)]
        _load_connections(self.client, ids)
        calls = self.client.execute.call_args_list
        self.assertEqual(len(calls), 2)
        self.assertEqual([len(call.kwargs["external_tables"][0]["data"]) for call in calls], [5000, 1])
