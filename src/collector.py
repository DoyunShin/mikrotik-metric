import sys
import time
from datetime import datetime

import requests

from .clickhouse import insert_records
from .config import Settings
from .geoip import GeoIP
from .records import InvalidConnection, build_records


def fetch_connections(settings: Settings) -> list[dict]:
    """Fetch the current firewall connection table."""
    with requests.Session() as session:
        session.auth = (settings.api_user, settings.api_password)
        response = session.get(
            f"{settings.api_base_url}/ip/firewall/connection", verify=settings.verify_ssl, timeout=30
        )
        response.raise_for_status()
        return response.json()


def collect_and_push_metrics(settings: Settings, geoip: GeoIP, retry: bool = False) -> None:
    """Collect RouterOS connections and store a batch in ClickHouse.

    Args:
        settings: RouterOS and ClickHouse configuration.
        geoip: Lookup state shared across batches.
        retry: Whether this cycle is already retrying a failed request.

    Returns:
        None. Failures are reported to standard error.
    """
    print(f"[{time.ctime()}] Cycle Started.")
    start_ts = time.time()
    try:
        api_start = time.time()
        connections = fetch_connections(settings)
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

    except requests.exceptions.RequestException as e:
        print(f"[{time.ctime()}] Error connecting to MikroTik REST API: {e}", file=sys.stderr)
        if not retry:
            print(f"[{time.ctime()}] Retrying now")
            time.sleep(0.2)
            collect_and_push_metrics(settings, geoip, retry=True)
    except Exception as e:
        print(f"[{time.ctime()}] An unexpected error occurred: {e}", file=sys.stderr)
