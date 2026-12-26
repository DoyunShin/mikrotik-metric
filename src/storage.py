import uuid
from collections import OrderedDict
from dataclasses import dataclass

from clickhouse_driver import Client

from .clickhouse import create_client
from .config import Settings
from .records import ConnectionSnapshot


CONNECTIONS_TABLE = "connections"
METRICS_TABLE = "connection_metrics"
METADATA_TABLE = "ip_metadata"

_CONNECTION_COLUMNS = "connection_id, routeros_id, src_ip, src_port, dst_ip, dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, protocol, is_private"
_METRIC_COLUMNS = "current_time, connection_id, scrape_interval, orig_bytes, orig_packets, orig_rate, orig_fasttrack_bytes, orig_fasttrack_packets, repl_bytes, repl_packets, repl_rate, repl_fasttrack_bytes, repl_fasttrack_packets, tcp_state, timeout"
_METADATA_COLUMNS = "ip, observed_at, asn, asn_name, country, country_name, city, latitude, longitude"
_LOOKUP_CHUNK_SIZE = 5000


class StorageCache:
    """Bounded cache of database-confirmed dimensions and IP metadata."""

    def __init__(self, max_connections: int = 262144, max_addresses: int = 65536) -> None:
        """Create empty least-recently-used caches.

        Args:
            max_connections: Maximum confirmed connection IDs retained.
            max_addresses: Maximum latest IP metadata values retained.

        Returns:
            None.
        """
        if max_connections < 1 or max_addresses < 1:
            raise ValueError("Storage cache sizes must be positive")
        self.max_connections = max_connections
        self.max_addresses = max_addresses
        self.connections: OrderedDict[uuid.UUID, None] = OrderedDict()
        self.metadata: OrderedDict[str, tuple] = OrderedDict()

    def remember_connection(self, connection_id: uuid.UUID) -> None:
        """Remember a database-confirmed connection ID."""
        self.connections[connection_id] = None
        self.connections.move_to_end(connection_id)
        if len(self.connections) > self.max_connections:
            self.connections.popitem(last=False)

    def remember_metadata(self, ip: str, values: tuple) -> None:
        """Remember database-confirmed metadata for an IP address."""
        self.metadata[ip] = values
        self.metadata.move_to_end(ip)
        if len(self.metadata) > self.max_addresses:
            self.metadata.popitem(last=False)

    def forget_metadata(self, ip: str) -> None:
        """Remove metadata whose insert result is uncertain."""
        self.metadata.pop(ip, None)


@dataclass(frozen=True)
class StoreResult:
    """Counts written by one storage batch."""

    metrics: int
    connections: int
    metadata: int


def _load_connections(client: Client, connection_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    known: set[uuid.UUID] = set()
    for offset in range(0, len(connection_ids), _LOOKUP_CHUNK_SIZE):
        chunk = connection_ids[offset:offset + _LOOKUP_CHUNK_SIZE]
        rows = client.execute(
            f"SELECT connection_id FROM {CONNECTIONS_TABLE} FINAL "
            "WHERE connection_id IN (SELECT connection_id FROM lookup_connections)",
            external_tables=[{
                "name": "lookup_connections",
                "structure": [("connection_id", "UUID")],
                "data": [(connection_id,) for connection_id in chunk],
            }],
        )
        known.update(row[0] if isinstance(row[0], uuid.UUID) else uuid.UUID(str(row[0])) for row in rows)
    return known


def _load_metadata(client: Client, addresses: list[str]) -> dict[str, tuple]:
    latest: dict[str, tuple] = {}
    for offset in range(0, len(addresses), _LOOKUP_CHUNK_SIZE):
        chunk = addresses[offset:offset + _LOOKUP_CHUNK_SIZE]
        rows = client.execute(
            f"SELECT ip, asn, asn_name, country, country_name, city, latitude, longitude "
            f"FROM {METADATA_TABLE} WHERE ip IN (SELECT ip FROM lookup_addresses) "
            "ORDER BY ip, observed_at DESC LIMIT 1 BY ip",
            external_tables=[{
                "name": "lookup_addresses",
                "structure": [("ip", "IPv4")],
                "data": [(ip,) for ip in chunk],
            }],
        )
        latest.update((str(row[0]), tuple(row[1:])) for row in rows)
    return latest


def _insert_rows(client: Client, table: str, columns: str, rows: list[tuple]) -> None:
    if rows:
        client.execute(f"INSERT INTO {table} ({columns}) VALUES", rows)


def store_snapshots(settings: Settings, snapshots: list[ConnectionSnapshot], cache: StorageCache) -> StoreResult:
    """Persist normalized snapshots while avoiding repeated dimension rows.

    Args:
        settings: ClickHouse connection configuration.
        snapshots: Valid snapshots sharing one collection timestamp.
        cache: Database-confirmed state shared across collection cycles.

    Returns:
        Counts inserted into the metric, connection, and metadata tables.
    """
    if not snapshots:
        return StoreResult(0, 0, 0)

    connections = {snapshot.connection.connection_id: snapshot.connection for snapshot in snapshots}
    metadata = {record.ip: record for snapshot in snapshots for record in snapshot.metadata}
    client = create_client(settings, settings.clickhouse_db)
    try:
        uncached_ids = [connection_id for connection_id in connections if connection_id not in cache.connections]
        known_ids = _load_connections(client, uncached_ids)
        new_connections = [connections[key].as_tuple() for key in uncached_ids if key not in known_ids]
        _insert_rows(client, CONNECTIONS_TABLE, _CONNECTION_COLUMNS, new_connections)
        for connection_id in connections:
            cache.remember_connection(connection_id)

        uncached_ips = [ip for ip in metadata if ip not in cache.metadata]
        known_metadata = _load_metadata(client, uncached_ips)
        changed_metadata = [
            record for ip, record in metadata.items()
            if cache.metadata.get(ip, known_metadata.get(ip)) != record.values()
        ]
        # A lost response can mean the server committed a new version.
        for record in changed_metadata:
            cache.forget_metadata(record.ip)
        _insert_rows(client, METADATA_TABLE, _METADATA_COLUMNS, [record.as_tuple() for record in changed_metadata])
        for record in metadata.values():
            cache.remember_metadata(record.ip, record.values())

        metric_rows = [snapshot.metric.as_tuple() for snapshot in snapshots]
        _insert_rows(client, METRICS_TABLE, _METRIC_COLUMNS, metric_rows)
        return StoreResult(len(metric_rows), len(new_connections), len(changed_metadata))
    finally:
        client.disconnect()
