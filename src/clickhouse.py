from clickhouse_driver import Client

from .config import Settings


_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS {table} (
    current_time           DateTime,

    connection_id          FixedString(64),

    src_ip                 IPv4,
    src_port               UInt16,
    dst_ip                 IPv4,
    dst_port               UInt16,

    protocol               LowCardinality(String),
    bytes                  UInt64,
    packets                UInt64,
    rate                   UInt64,
    fasttrack_bytes        UInt64,
    fasttrack_packets      UInt64,
    tcp_state              LowCardinality(String),
    timeout                UInt32,

    src_asn                UInt32,
    src_asn_name           LowCardinality(String),
    src_country            LowCardinality(FixedString(2)),
    src_country_name       LowCardinality(String),
    src_city               String,
    src_latitude           Int32,
    src_longitude          Int32,
    dst_asn                UInt32,
    dst_asn_name           LowCardinality(String),
    dst_country            LowCardinality(FixedString(2)),
    dst_country_name       LowCardinality(String),
    dst_city               String,
    dst_latitude           Int32,
    dst_longitude          Int32,

    is_private             UInt8
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(current_time)
ORDER BY (current_time, connection_id, src_ip, dst_ip);
"""


def create_client(settings: Settings, database: str | None = None) -> Client:
    """Connect to ClickHouse using the collector credentials.

    Args:
        settings: Collector configuration.
        database: Database to use, or None for the server default.

    Returns:
        A ClickHouse client for the selected database.
    """
    options = {} if database is None else {"database": database}
    return Client(
        host=settings.clickhouse_host,
        port=settings.clickhouse_port,
        user=settings.clickhouse_user,
        password=settings.clickhouse_password,
        **options,
    )


def initialize_database(settings: Settings) -> None:
    """Check connectivity and create missing database objects.

    Args:
        settings: ClickHouse connection and schema configuration.

    Returns:
        None. Existing tables are preserved.
    """
    client = create_client(settings)
    client.execute("SELECT 1")
    print("Successfully connected to ClickHouse (default).")
    client.execute(f"CREATE DATABASE IF NOT EXISTS {settings.clickhouse_db}")
    print(f"Database '{settings.clickhouse_db}' verified/created.")
    client = create_client(settings, settings.clickhouse_db)
    client.execute(_CREATE_TABLE.format(table=settings.clickhouse_table))
    print("Database schema verified.")


def insert_records(settings: Settings, records: list[tuple]) -> None:
    """Insert a batch of connection rows.

    Args:
        settings: ClickHouse connection and table configuration.
        records: Rows in table column order.

    Returns:
        None. Insert errors propagate to the collection cycle.
    """
    client = create_client(settings, settings.clickhouse_db)
    client.execute(f"INSERT INTO {settings.clickhouse_table} VALUES", records)
