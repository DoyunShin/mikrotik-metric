import sys
from contextlib import closing

import roul.thread
import urllib3

from .clickhouse import initialize_database
from .collector import collect_and_push_metrics
from .config import load_settings
from .geoip import GeoIP
from .mikrotik import create_client
from .storage import StorageCache


def main() -> None:
    """Initialize storage and lookup data, then schedule collection.

    Returns:
        None. The collector runs until interrupted.
    """
    try:
        settings = load_settings()
    except ValueError as exc:
        sys.exit(f"Invalid configuration: {exc}")
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    print("MikroTik to ClickHouse data pusher started.")
    try:
        initialize_database(settings)
    except Exception as exc:
        print(f"Error initializing ClickHouse: {exc}", file=sys.stderr)
        sys.exit(1)

    geoip = GeoIP(settings.geoip_db_dir, settings.user_agent, settings.maxmind_auth)
    try:
        try:
            geoip.load_geoip_db()
            geoip.update_asn()
        except Exception as exc:
            sys.exit(f"Error initializing GeoIP or ASN data: {exc}")

        with closing(create_client(settings)) as client:
            storage_cache = StorageCache()
            if not roul.thread.start(
                "scrape_and_push", settings.scrape_interval, collect_and_push_metrics, settings, geoip, client, storage_cache
            ):
                sys.exit("Failed to start the collector scheduler")
            try:
                geoip.refresh_databases()
            finally:
                roul.thread.stop("scrape_and_push")
    finally:
        geoip.close()


if __name__ == "__main__":
    main()
