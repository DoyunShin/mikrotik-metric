import time
import sys
import os
import re
import ipaddress
import threading
import geoip2.database
from geoip2.errors import AddressNotFoundError
from datetime import datetime
from clickhouse_driver import Client
from hashlib import sha256
from functools import lru_cache
import requests
import urllib3
import roul
import roul.asn
import roul.thread

# Disable InsecureRequestWarning
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- Load .env file manually if exists (without python-dotenv) ---
if os.path.exists('.env'):
    try:
        with open('.env', 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' in line:
                    key, value = line.split('=', 1)
                    # Remove potential quotes around values
                    value = value.strip().strip("'").strip('"')
                    os.environ.setdefault(key.strip(), value)
    except Exception as e:
        print(f"Warning: Failed to load .env file: {e}", file=sys.stderr)

# --- MikroTik REST API Connection Settings ---
ROUTER_IP = os.getenv('MIKROTIK_ROUTER_IP', '192.168.90.1')
API_USER = os.getenv('MIKROTIK_API_USER', 'api_user')
API_PASSWORD = os.getenv('MIKROTIK_API_PASSWORD', 'your_password')
API_BASE_URL = f"https://{ROUTER_IP}/rest"
VERIFY_SSL = bool(os.getenv('MIKROTIK_VERIFY_SSL', 'False').lower() in ('true', '1', 't'))
SCRAPE_INTERVAL = int(os.getenv('SCRAPE_INTERVAL', '10'))

# --- ClickHouse Database Settings ---
CLICKHOUSE_HOST = os.getenv('CLICKHOUSE_HOST', 'localhost')
CLICKHOUSE_PORT = int(os.getenv('CLICKHOUSE_PORT', '9000'))
CLICKHOUSE_USER = os.getenv('CLICKHOUSE_USER', 'default')
CLICKHOUSE_PASSWORD = os.getenv('CLICKHOUSE_PASSWORD', '')
CLICKHOUSE_DB = os.getenv('CLICKHOUSE_DB', 'mikro_traffic')
CLICKHOUSE_TABLE = os.getenv('CLICKHOUSE_TABLE', 'mikrotik_connections')

# --- GeoIP2 Database Settings ---
GEOIP_DB_DIR = os.getenv('GEOIP_DB_DIR', '.')
COUNTRY_DB_PATH = os.path.join(GEOIP_DB_DIR, 'GeoLite2-Country.mmdb')
CITY_DB_PATH = os.path.join(GEOIP_DB_DIR, 'GeoLite2-City.mmdb')
roul.asn.UA = os.getenv('UA', 'MikrotikTrafficScraper - yourmail@orgdomain.net')

country_reader: geoip2.database.Reader | None = None
city_reader: geoip2.database.Reader | None = None
geo_lock = threading.Lock()
asn_names = roul.asn.ASNS
asn_table = roul.asn.TABLE_IPV4


def load_geoip_db() -> None:
    global country_reader, city_reader
    country = geoip2.database.Reader(COUNTRY_DB_PATH)
    try:
        city = geoip2.database.Reader(CITY_DB_PATH)
    except Exception:
        country.close()
        raise

    with geo_lock:
        previous = (country_reader, city_reader)
        country_reader, city_reader = country, city
        get_geo_info_from_ip.cache_clear()
    for reader in previous:
        if reader is not None:
            try:
                reader.close()
            except Exception as exc:
                print(f"Error closing replaced GeoIP reader: {exc}", file=sys.stderr)


def update_asn() -> None:
    global asn_names, asn_table
    # Keep lookups on the last complete snapshot during the network download.
    previous = (roul.asn.ASNS, roul.asn.TABLE_IPV4, roul.asn.TABLE_IPV6, roul.asn.UPDATED_AT)
    try:
        roul.asn.update()
        root = roul.asn.TABLE_IPV4.root
        if not roul.asn.ASNS or (root.left is None and root.right is None and root.data == -1):
            raise RuntimeError("Empty ASN data")
    except Exception:
        roul.asn.ASNS, roul.asn.TABLE_IPV4, roul.asn.TABLE_IPV6, roul.asn.UPDATED_AT = previous
        raise
    with geo_lock:
        asn_names, asn_table = roul.asn.ASNS, roul.asn.TABLE_IPV4
        get_geo_info_from_ip.cache_clear()


def refresh_databases() -> None:
    while True:
        time.sleep(86400)
        for refresh in (load_geoip_db, update_asn):
            try:
                refresh()
            except Exception as exc:
                print(f"Error refreshing {refresh.__name__}: {exc}", file=sys.stderr)


class InvalidConnection(ValueError):
    """A router record cannot be represented by the table schema."""


def parse_unsigned(value: str | int, bits: int) -> int:
    if type(value) not in (str, int):
        raise InvalidConnection("Invalid numeric field")
    try:
        number = int(value)
    except ValueError as exc:
        raise InvalidConnection("Invalid numeric field") from exc
    if not 0 <= number < 2 ** bits:
        raise InvalidConnection(f"Value outside UInt{bits} range")
    return number


def split_ip_port(address: str, conn: dict, prefix: str) -> tuple[str, int]:
    if not isinstance(address, str):
        raise InvalidConnection("Invalid address")
    ip, separator, port = address.partition(':')
    try:
        ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError as exc:
        raise InvalidConnection("Invalid IPv4 address") from exc
    return ip, parse_unsigned(port if separator else conn.get(f'{prefix}-port', 0), 16)


def parse_timeout(timeout_str: str) -> int:
    if not isinstance(timeout_str, str):
        raise InvalidConnection("Invalid timeout")
    if re.fullmatch(r'\d+(?::\d+){1,2}', timeout_str):
        seconds = 0
        for part in timeout_str.split(':'):
            seconds = seconds * 60 + parse_unsigned(part, 32)
    elif re.fullmatch(r'(?:\d+[wdhms])+', timeout_str):
        multipliers = {'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}
        seconds = sum(parse_unsigned(val, 32) * multipliers[unit]
                      for val, unit in re.findall(r'(\d+)([wdhms])', timeout_str))
    else:
        return parse_unsigned(timeout_str, 32)
    return parse_unsigned(seconds, 32)


def is_ip_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


@lru_cache(maxsize=16384)
def get_geo_info_from_ip(ipaddr: str) -> dict[str, str | int | float]:
    try:
        city = city_reader.city(ipaddr)
    except AddressNotFoundError:
        city = None

    try:
        asn = asn_table.search_best(ipaddr)
        asn_name = asn_names[asn]
    except (ValueError, KeyError):
        asn = 0
        asn_name = ""

    return {
        "asn": asn,
        "asn_name": asn_name or "",
        "country": (city.registered_country.iso_code or "")[:2] if city else "",
        "country_name": (city.registered_country.name or "") if city else "",
        "city": (city.city.name or "") if city else "",
        "latitude": int((city.location.latitude or 0) * 1000) if city else 0,
        "longitude": int((city.location.longitude or 0) * 1000) if city else 0,
    }


def build_records(conn: dict, current_time: datetime) -> tuple[tuple, tuple]:
    if not isinstance(conn, dict):
        raise InvalidConnection("Invalid connection")
    _id = conn.get('.id', '0')
    src_address_full = conn.get('src-address', 'unknown')
    dst_address_full = conn.get('dst-address', 'unknown')
    reply_src_address_full = conn.get('reply-src-address', 'unknown')
    reply_dst_address_full = conn.get('reply-dst-address', 'unknown')
    protocol = conn.get('protocol', 'unknown')
    orig_bytes = parse_unsigned(conn.get('orig-bytes', '0'), 64)
    orig_packets = parse_unsigned(conn.get('orig-packets', '0'), 64)
    orig_rate = parse_unsigned(conn.get('orig-rate', '0'), 64)
    orig_fasttrack_bytes = parse_unsigned(conn.get('orig-fasttrack-bytes', '0'), 64)
    orig_fasttrack_packets = parse_unsigned(conn.get('orig-fasttrack-packets', '0'), 64)
    repl_bytes = parse_unsigned(conn.get('repl-bytes', '0'), 64)
    repl_packets = parse_unsigned(conn.get('repl-packets', '0'), 64)
    repl_rate = parse_unsigned(conn.get('repl-rate', '0'), 64)
    repl_fasttrack_bytes = parse_unsigned(conn.get('repl-fasttrack-bytes', '0'), 64)
    repl_fasttrack_packets = parse_unsigned(conn.get('repl-fasttrack-packets', '0'), 64)
    tcp_state = conn.get('tcp-state', 'none')
    if not isinstance(protocol, str) or not isinstance(tcp_state, str):
        raise InvalidConnection("Invalid protocol or TCP state")
    timeout_str = conn.get('timeout', '0')
    timeout = parse_timeout(timeout_str)

    connection_id = sha256(f"{_id}{src_address_full}{dst_address_full}{protocol}".encode()).hexdigest()

    if protocol == "tcp":
        tcp_state = conn.get('tcp-state', 'unknown')

    src_ip, src_port = split_ip_port(src_address_full, conn, 'src')
    dst_ip, dst_port = split_ip_port(dst_address_full, conn, 'dst')
    reply_src_ip, reply_src_port = split_ip_port(reply_src_address_full, conn, 'reply-src')
    reply_dst_ip, reply_dst_port = split_ip_port(reply_dst_address_full, conn, 'reply-dst')

    # Determine if connection is strictly private (both ends are private)
    is_private = 1 if (is_ip_private(src_ip) and is_ip_private(dst_ip)) else 0

    with geo_lock:
        src_geo_info = get_geo_info_from_ip(src_ip)
        dst_geo_info = get_geo_info_from_ip(dst_ip)
        reply_src_geo_info = get_geo_info_from_ip(reply_src_ip)
        reply_dst_geo_info = get_geo_info_from_ip(reply_dst_ip)

    return (
        (
            current_time,
            connection_id,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
            orig_bytes,
            orig_packets,
            orig_rate,
            orig_fasttrack_bytes,
            orig_fasttrack_packets,
            tcp_state,
            timeout,
            src_geo_info['asn'],
            src_geo_info['asn_name'],
            src_geo_info['country'],
            src_geo_info['country_name'],
            src_geo_info['city'],
            src_geo_info['latitude'],
            src_geo_info['longitude'],
            dst_geo_info['asn'],
            dst_geo_info['asn_name'],
            dst_geo_info['country'],
            dst_geo_info['country_name'],
            dst_geo_info['city'],
            dst_geo_info['latitude'],
            dst_geo_info['longitude'],
            is_private
        ),
        (
            current_time,
            connection_id,
            reply_src_ip,
            reply_src_port,
            reply_dst_ip,
            reply_dst_port,
            protocol,
            repl_bytes,
            repl_packets,
            repl_rate,
            repl_fasttrack_bytes,
            repl_fasttrack_packets,
            tcp_state,
            timeout,
            reply_src_geo_info['asn'],
            reply_src_geo_info['asn_name'],
            reply_src_geo_info['country'],
            reply_src_geo_info['country_name'],
            reply_src_geo_info['city'],
            reply_src_geo_info['latitude'],
            reply_src_geo_info['longitude'],
            reply_dst_geo_info['asn'],
            reply_dst_geo_info['asn_name'],
            reply_dst_geo_info['country'],
            reply_dst_geo_info['country_name'],
            reply_dst_geo_info['city'],
            reply_dst_geo_info['latitude'],
            reply_dst_geo_info['longitude'],
            is_private
        ),
    )


def collect_and_push_metrics(retry: bool = False) -> None:
    print(f"[{time.ctime()}] Cycle Started.")
    start_ts = time.time()
    try:
        session = requests.Session()
        session.auth = (API_USER, API_PASSWORD)
        connections_url = f"{API_BASE_URL}/ip/firewall/connection"
        
        # Measure API fetch time
        api_start = time.time()
        connection_response = session.get(connections_url, verify=VERIFY_SSL, timeout=30)
        connection_response.raise_for_status()
        connections = connection_response.json()
        api_duration = time.time() - api_start
        
        # print(f"[{time.ctime()}] Fetched {len(connections)} connections in {api_duration:.2f}s.")

        records_to_insert = []
        current_time = datetime.now()

        # Measure Processing time
        process_start = time.time()
        skipped = 0
        for conn in connections:
            try:
                records_to_insert.extend(build_records(conn, current_time))
            except InvalidConnection:
                skipped += 1
        if skipped:
            print(f"[{time.ctime()}] Skipped {skipped} invalid connections.", file=sys.stderr)

        process_duration = time.time() - process_start
        
        if records_to_insert:
            # Measure DB Insert time
            db_start = time.time()
            client = Client(host=CLICKHOUSE_HOST, port=CLICKHOUSE_PORT, user=CLICKHOUSE_USER, password=CLICKHOUSE_PASSWORD, database=CLICKHOUSE_DB)
            client.execute(f"INSERT INTO {CLICKHOUSE_TABLE} VALUES", records_to_insert)
            db_duration = time.time() - db_start
            
            total_duration = time.time() - start_ts
            print(f"[{time.ctime()}] Inserted {len(records_to_insert)} records. (API: {api_duration:.2f}s, Proc: {process_duration:.2f}s, DB: {db_duration:.2f}s, Total: {total_duration:.2f}s)")
            
            # if total_duration > SCRAPE_INTERVAL * 0.8:
            #     print(f"WARNING: Scrape took {total_duration:.2f}s, which is close to or exceeds interval {SCRAPE_INTERVAL}s!", file=sys.stderr)
        else:
            print(f"[{time.ctime()}] No records to push.")

    except requests.exceptions.RequestException as e:
        print(f"[{time.ctime()}] Error connecting to MikroTik REST API: {e}", file=sys.stderr)
        if not retry:
            print(f"[{time.ctime()}] Retrying now")
            time.sleep(0.2)
            collect_and_push_metrics(retry=True)
    except Exception as e:
        print(f"[{time.ctime()}] An unexpected error occurred: {e}", file=sys.stderr)


def main() -> None:
    print("MikroTik to ClickHouse data pusher started.")

    # Check clickhouse connection & Create DB if needed
    try:
        # Connect to 'default' database first to ensure target DB exists
        client = Client(host=CLICKHOUSE_HOST, port=CLICKHOUSE_PORT, user=CLICKHOUSE_USER, password=CLICKHOUSE_PASSWORD)
        client.execute("SELECT 1")
        print("Successfully connected to ClickHouse (default).")
        
        client.execute(f"CREATE DATABASE IF NOT EXISTS {CLICKHOUSE_DB}")
        print(f"Database '{CLICKHOUSE_DB}' verified/created.")
        
        # Now connect to the specific database
        client = Client(host=CLICKHOUSE_HOST, port=CLICKHOUSE_PORT, user=CLICKHOUSE_USER, password=CLICKHOUSE_PASSWORD, database=CLICKHOUSE_DB)
        
        # Automatically create table if not exists using the global variable
        client.execute(create_table)
        print("Database schema verified.")

    except Exception as e:
        print(f"Error initializing ClickHouse: {e}", file=sys.stderr)
        sys.exit(1)
    
    try:
        load_geoip_db()
        update_asn()
    except Exception as exc:
        sys.exit(f"Error initializing GeoIP or ASN data: {exc}")

    threading.Thread(target=refresh_databases, daemon=True).start()
    roul.thread.start("scrape_and_push", SCRAPE_INTERVAL, collect_and_push_metrics)

    while True:
        time.sleep(3600)

create_table = f"""
CREATE TABLE IF NOT EXISTS {CLICKHOUSE_TABLE} (
    current_time           DateTime,

    -- 각 연결에 부여하는 SHA-256 해시
    connection_id          FixedString(64),

    -- 트래픽 주소 및 포트 필드
    src_ip                 IPv4,
    src_port               UInt16,
    dst_ip                 IPv4,
    dst_port               UInt16,

    -- 기타 필드들
    protocol               LowCardinality(String),
    bytes                  UInt64,
    packets                UInt64,
    rate                   UInt64,
    fasttrack_bytes        UInt64,
    fasttrack_packets      UInt64,
    tcp_state              LowCardinality(String),
    timeout                UInt32,

    -- 지리 정보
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
    
    -- 추가된 필드
    is_private             UInt8
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(current_time)
ORDER BY (current_time, connection_id, src_ip, dst_ip);
"""

if __name__ == '__main__':
    main()