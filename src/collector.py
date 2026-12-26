import ssl
import sys
import time
from datetime import datetime

from requests import exceptions as http_errors

from .clickhouse import insert_records
from .config import Settings
from .geoip import GeoIP
from .mikrotik import NativeClient, RestClient
from .mikrotik.native import NativeError
from .records import InvalidConnection, build_records


def _fetch_connections(client: RestClient | NativeClient) -> list[dict]:
    try:
        return client.fetch_connections()
    except (ssl.SSLError, http_errors.SSLError):
        raise
    except OSError as exc:
        # All requests exceptions inherit OSError, including HTTP status errors.
        if isinstance(exc, http_errors.RequestException) and not isinstance(exc, (http_errors.ConnectionError, http_errors.Timeout)):
            raise
        print(f"[{time.ctime()}] RouterOS request failed: {exc}. Retrying once.", file=sys.stderr)
        time.sleep(0.2)
        return client.fetch_connections()


def collect_and_push_metrics(settings: Settings, geoip: GeoIP, client: RestClient | NativeClient) -> None:
    """Collect RouterOS connections and store a batch in ClickHouse.

    Args:
        settings: RouterOS and ClickHouse configuration.
        geoip: Lookup state shared across batches.
        client: RouterOS transport shared across collection cycles.

    Returns:
        None. Failures are reported to standard error.
    """
    print(f"[{time.ctime()}] Cycle Started.")
    start_ts = time.time()
    try:
        api_start = time.time()
        try:
            connections = _fetch_connections(client)
        except (OSError, NativeError) as exc:
            print(f"[{time.ctime()}] RouterOS {settings.api_mode} request failed: {exc}", file=sys.stderr)
            return
        api_duration = time.time() - api_start

        records_to_insert = []
        current_time = datetime.now()

        # Measure Processing time
        process_start = time.time()
        skipped = 0
        for conn in connections:
            try:
                records_to_insert.extend(build_records(conn, current_time, geoip))
            except InvalidConnection:
                skipped += 1
        if skipped:
            print(f"[{time.ctime()}] Skipped {skipped} invalid connections.", file=sys.stderr)

        process_duration = time.time() - process_start

        if records_to_insert:
            # Measure DB Insert time
            db_start = time.time()
            insert_records(settings, records_to_insert)
            db_duration = time.time() - db_start

            total_duration = time.time() - start_ts
            print(f"[{time.ctime()}] Inserted {len(records_to_insert)} records. (API: {api_duration:.2f}s, Proc: {process_duration:.2f}s, DB: {db_duration:.2f}s, Total: {total_duration:.2f}s)")
        else:
            print(f"[{time.ctime()}] No records to push.")

    except Exception as e:
        print(f"[{time.ctime()}] An unexpected error occurred: {e}", file=sys.stderr)
