import importlib
import os
from pathlib import Path
import subprocess
import sys
import time
from types import ModuleType
import uuid

from clickhouse_driver import Client


APP_PATH = Path(__file__).with_name("app.py")
DEFAULT_RUNTIME_SECONDS = 150
TEST_TABLE = "mikrotik_connections"


def generate_test_database_name() -> str:
    """Return a unique database name owned by this verification run."""
    return f"mikrotik_verify_{uuid.uuid4().hex}"


def load_app_for_database(database_name: str) -> ModuleType:
    """Load the application after selecting its isolated test database."""
    os.environ["CLICKHOUSE_DB"] = database_name
    os.environ["CLICKHOUSE_TABLE"] = TEST_TABLE
    return importlib.import_module("app")


def create_client(app_module: ModuleType, database: str | None = None) -> Client:
    """Create a ClickHouse client using application connection settings."""
    settings = {
        "host": app_module.CLICKHOUSE_HOST,
        "port": app_module.CLICKHOUSE_PORT,
        "user": app_module.CLICKHOUSE_USER,
        "password": app_module.CLICKHOUSE_PASSWORD,
    }
    if database is not None:
        settings["database"] = database
    return Client(**settings)


def wait_for_clickhouse(app_module: ModuleType, attempts: int = 30) -> bool:
    """Wait until ClickHouse accepts a query."""
    print("Waiting for ClickHouse to be ready...")
    for _ in range(attempts):
        try:
            create_client(app_module).execute("SELECT 1")
            print("ClickHouse is ready.")
            return True
        except Exception as error:
            print(f"Connection failed: {error}")
            time.sleep(1)
    return False


def create_test_database(app_module: ModuleType, database_name: str) -> None:
    """Create the isolated database and fail if its name already exists."""
    create_client(app_module).execute(f"CREATE DATABASE {database_name}")


def drop_test_database(app_module: ModuleType, database_name: str) -> None:
    """Drop the database created and owned by this verification run."""
    create_client(app_module).execute(f"DROP DATABASE {database_name}")


def run_application(database_name: str, runtime_seconds: int) -> None:
    """Run the collector temporarily with the isolated database selected."""
    child_environment = os.environ.copy()
    child_environment["CLICKHOUSE_DB"] = database_name
    child_environment["CLICKHOUSE_TABLE"] = TEST_TABLE
    process = subprocess.Popen([sys.executable, str(APP_PATH)], env=child_environment)
    try:
        try:
            exit_code = process.wait(timeout=runtime_seconds)
        except subprocess.TimeoutExpired:
            return
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    raise RuntimeError(f"Collector exited early with status {exit_code}")


def get_row_count(app_module: ModuleType, database_name: str) -> int:
    """Return the number of rows collected in the isolated database."""
    client = create_client(app_module, database_name)
    result = client.execute(f"SELECT count() FROM {TEST_TABLE}")
    return result[0][0]


def run_test(runtime_seconds: int = DEFAULT_RUNTIME_SECONDS) -> int:
    """Run an isolated collector verification and return a process exit code."""
    database_name = generate_test_database_name()
    app_module = load_app_for_database(database_name)
    database_created = False
    result = 1

    try:
        if not wait_for_clickhouse(app_module):
            print("Failed to connect to ClickHouse.", file=sys.stderr)
        else:
            create_test_database(app_module, database_name)
            database_created = True
            print(f"Created isolated test database '{database_name}'.")

            run_application(database_name, runtime_seconds)
            row_count = get_row_count(app_module, database_name)
            print(f"Data rows: {row_count}")

            if row_count == 0:
                print("Verification failed: no data collected.", file=sys.stderr)
            else:
                result = 0
    except Exception as error:
        print(f"Verification failed: {error}", file=sys.stderr)
    finally:
        if database_created:
            try:
                drop_test_database(app_module, database_name)
                print(f"Dropped isolated test database '{database_name}'.")
            except Exception as error:
                print(f"Failed to drop isolated test database: {error}", file=sys.stderr)
                result = 1

    if result == 0:
        print("Verification passed.")
    return result


if __name__ == "__main__":
    sys.exit(run_test())
