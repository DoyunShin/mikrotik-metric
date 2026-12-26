from pathlib import Path

from clickhouse_driver import Client

from .config import Settings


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
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    for statement in schema.split(";"):
        if statement.strip():
            client.execute(statement)
    print("Database schema verified.")
