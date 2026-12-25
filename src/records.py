import ipaddress
import re
from datetime import datetime
from hashlib import sha256

from .geoip import GeoIP


class InvalidConnection(ValueError):
    """A router record cannot be represented by the table schema."""


def _parse_unsigned(value: str | int, bits: int) -> int:
    if type(value) not in (str, int):
        raise InvalidConnection("Invalid numeric field")
    try:
        number = int(value)
    except ValueError as exc:
        raise InvalidConnection("Invalid numeric field") from exc
    if not 0 <= number < 2 ** bits:
        raise InvalidConnection(f"Value outside UInt{bits} range")
    return number


def _split_ip_port(address: str, conn: dict, prefix: str) -> tuple[str, int]:
    if not isinstance(address, str):
        raise InvalidConnection("Invalid address")
    ip, separator, port = address.partition(':')
    try:
        ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError as exc:
        raise InvalidConnection("Invalid IPv4 address") from exc
    return ip, _parse_unsigned(port if separator else conn.get(f'{prefix}-port', 0), 16)


def _parse_timeout(timeout_str: str) -> int:
    if not isinstance(timeout_str, str):
        raise InvalidConnection("Invalid timeout")
    if re.fullmatch(r'\d+(?::\d+){1,2}', timeout_str):
        seconds = 0
        for part in timeout_str.split(':'):
            seconds = seconds * 60 + _parse_unsigned(part, 32)
    elif re.fullmatch(r'(?:\d+[wdhms])+', timeout_str):
        multipliers = {'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}
        seconds = sum(_parse_unsigned(val, 32) * multipliers[unit]
                      for val, unit in re.findall(r'(\d+)([wdhms])', timeout_str))
    else:
        return _parse_unsigned(timeout_str, 32)
    return _parse_unsigned(seconds, 32)


def _is_ip_private(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def build_records(conn: dict, current_time: datetime, geoip: GeoIP) -> tuple[tuple, tuple]:
    """Convert a RouterOS connection into its two ClickHouse rows.

    Args:
        conn: RouterOS connection fields.
        current_time: Timestamp shared by the collection batch.
        geoip: Lookup state for the connection endpoints.

    Returns:
        Original and reply rows in table column order.
    """
    if not isinstance(conn, dict):
        raise InvalidConnection("Invalid connection")
    _id = conn.get('.id', '0')
    src_address_full = conn.get('src-address', 'unknown')
    dst_address_full = conn.get('dst-address', 'unknown')
    reply_src_address_full = conn.get('reply-src-address', 'unknown')
    reply_dst_address_full = conn.get('reply-dst-address', 'unknown')
    protocol = conn.get('protocol', 'unknown')
    orig_bytes = _parse_unsigned(conn.get('orig-bytes', '0'), 64)
    orig_packets = _parse_unsigned(conn.get('orig-packets', '0'), 64)
    orig_rate = _parse_unsigned(conn.get('orig-rate', '0'), 64)
    orig_fasttrack_bytes = _parse_unsigned(conn.get('orig-fasttrack-bytes', '0'), 64)
    orig_fasttrack_packets = _parse_unsigned(conn.get('orig-fasttrack-packets', '0'), 64)
    repl_bytes = _parse_unsigned(conn.get('repl-bytes', '0'), 64)
    repl_packets = _parse_unsigned(conn.get('repl-packets', '0'), 64)
    repl_rate = _parse_unsigned(conn.get('repl-rate', '0'), 64)
    repl_fasttrack_bytes = _parse_unsigned(conn.get('repl-fasttrack-bytes', '0'), 64)
    repl_fasttrack_packets = _parse_unsigned(conn.get('repl-fasttrack-packets', '0'), 64)
    tcp_state = conn.get('tcp-state', 'none')
    if not isinstance(protocol, str) or not isinstance(tcp_state, str):
        raise InvalidConnection("Invalid protocol or TCP state")
    timeout_str = conn.get('timeout', '0')
    timeout = _parse_timeout(timeout_str)

    connection_id = sha256(f"{_id}{src_address_full}{dst_address_full}{protocol}".encode()).hexdigest()

    if protocol == "tcp":
        tcp_state = conn.get('tcp-state', 'unknown')

    src_ip, src_port = _split_ip_port(src_address_full, conn, 'src')
    dst_ip, dst_port = _split_ip_port(dst_address_full, conn, 'dst')
    reply_src_ip, reply_src_port = _split_ip_port(reply_src_address_full, conn, 'reply-src')
    reply_dst_ip, reply_dst_port = _split_ip_port(reply_dst_address_full, conn, 'reply-dst')

    # Determine if connection is strictly private (both ends are private)
    is_private = 1 if (_is_ip_private(src_ip) and _is_ip_private(dst_ip)) else 0

    src_geo_info, dst_geo_info, reply_src_geo_info, reply_dst_geo_info = geoip.lookup_addresses(
        src_ip, dst_ip, reply_src_ip, reply_dst_ip
    )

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
