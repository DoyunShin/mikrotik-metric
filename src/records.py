import ipaddress
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime

from .geoip import GeoIP


CONNECTION_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/DoyunShin/mikrotik-metric")


class InvalidConnection(ValueError):
    """A router record cannot be represented by the table schema."""


@dataclass(frozen=True)
class ConnectionRecord:
    """Immutable connection identity and endpoint fields."""

    connection_id: uuid.UUID
    routeros_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    reply_src_ip: str
    reply_src_port: int
    reply_dst_ip: str
    reply_dst_port: int
    protocol: str
    is_private: int

    def as_tuple(self) -> tuple:
        """Return fields in the connections table column order."""
        return tuple(self.__dict__.values())


@dataclass(frozen=True)
class MetricRecord:
    """Counters and state observed during one scrape."""

    current_time: datetime
    connection_id: uuid.UUID
    scrape_interval: int
    orig_bytes: int
    orig_packets: int
    orig_rate: int
    orig_fasttrack_bytes: int
    orig_fasttrack_packets: int
    repl_bytes: int
    repl_packets: int
    repl_rate: int
    repl_fasttrack_bytes: int
    repl_fasttrack_packets: int
    tcp_state: str
    timeout: int

    def as_tuple(self) -> tuple:
        """Return fields in the connection_metrics table column order."""
        return tuple(self.__dict__.values())


@dataclass(frozen=True)
class IPMetadataRecord:
    """GeoIP and ASN values observed for one address."""

    ip: str
    observed_at: datetime
    asn: int
    asn_name: str
    country: str
    country_name: str
    city: str
    latitude: int
    longitude: int

    def as_tuple(self) -> tuple:
        """Return fields in the ip_metadata table column order."""
        return tuple(self.__dict__.values())

    def values(self) -> tuple:
        """Return metadata values used to detect changes."""
        return self.as_tuple()[2:]


@dataclass(frozen=True)
class ConnectionSnapshot:
    """Normalized rows derived from one RouterOS connection."""

    connection: ConnectionRecord
    metric: MetricRecord
    metadata: tuple[IPMetadataRecord, ...]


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
    ip, separator, port = address.partition(":")
    try:
        normalized_ip = str(ipaddress.IPv4Address(ip))
    except ipaddress.AddressValueError as exc:
        raise InvalidConnection("Invalid IPv4 address") from exc
    return normalized_ip, _parse_unsigned(port if separator else conn.get(f"{prefix}-port", 0), 16)


def _parse_timeout(timeout_str: str) -> int:
    if not isinstance(timeout_str, str):
        raise InvalidConnection("Invalid timeout")
    if re.fullmatch(r"\d+(?::\d+){1,2}", timeout_str):
        seconds = 0
        for part in timeout_str.split(":"):
            seconds = seconds * 60 + _parse_unsigned(part, 32)
    elif re.fullmatch(r"(?:\d+[wdhms])+", timeout_str):
        multipliers = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
        seconds = sum(_parse_unsigned(value, 32) * multipliers[unit] for value, unit in re.findall(r"(\d+)([wdhms])", timeout_str))
    else:
        return _parse_unsigned(timeout_str, 32)
    return _parse_unsigned(seconds, 32)


def _create_connection_id(routeros_id: str | None, protocol: str | None, endpoints: tuple[str | int, ...]) -> uuid.UUID:
    identity = json.dumps([1, routeros_id, protocol.lower() if protocol is not None else None, *endpoints], ensure_ascii=True, separators=(",", ":"))
    return uuid.uuid5(CONNECTION_NAMESPACE, identity)


def _create_metadata(ip: str, observed_at: datetime, values: dict[str, str | int | float]) -> IPMetadataRecord:
    return IPMetadataRecord(
        ip,
        observed_at,
        int(values["asn"]),
        str(values["asn_name"]),
        str(values["country"]),
        str(values["country_name"]),
        str(values["city"]),
        int(values["latitude"]),
        int(values["longitude"]),
    )


def build_snapshot(conn: dict, current_time: datetime, scrape_interval: int, geoip: GeoIP) -> ConnectionSnapshot:
    """Normalize one RouterOS connection into physical table records.

    Args:
        conn: RouterOS connection fields.
        current_time: Timestamp shared by the collection batch.
        scrape_interval: Configured scrape interval in seconds.
        geoip: Lookup state for the connection endpoints.

    Returns:
        Connection identity, metric observation, and endpoint metadata.
    """
    if not isinstance(conn, dict):
        raise InvalidConnection("Invalid connection")

    raw_routeros_id = conn.get(".id")
    raw_protocol = conn.get("protocol")
    if ".id" in conn and not isinstance(raw_routeros_id, str):
        raise InvalidConnection("Invalid RouterOS ID")
    if "protocol" in conn and not isinstance(raw_protocol, str):
        raise InvalidConnection("Invalid protocol")

    src_ip, src_port = _split_ip_port(conn.get("src-address", "unknown"), conn, "src")
    dst_ip, dst_port = _split_ip_port(conn.get("dst-address", "unknown"), conn, "dst")
    reply_src_ip, reply_src_port = _split_ip_port(conn.get("reply-src-address", "unknown"), conn, "reply-src")
    reply_dst_ip, reply_dst_port = _split_ip_port(conn.get("reply-dst-address", "unknown"), conn, "reply-dst")
    endpoints = (src_ip, src_port, dst_ip, dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port)
    connection_id = _create_connection_id(raw_routeros_id, raw_protocol, endpoints)
    protocol = raw_protocol if raw_protocol is not None else "unknown"
    tcp_state = conn.get("tcp-state", "unknown" if protocol == "tcp" else "none")
    if not isinstance(tcp_state, str):
        raise InvalidConnection("Invalid TCP state")

    connection = ConnectionRecord(
        connection_id,
        raw_routeros_id if raw_routeros_id is not None else "0",
        *endpoints,
        protocol,
        int(ipaddress.IPv4Address(src_ip).is_private and ipaddress.IPv4Address(dst_ip).is_private),
    )
    metric = MetricRecord(
        current_time,
        connection_id,
        _parse_unsigned(scrape_interval, 32),
        _parse_unsigned(conn.get("orig-bytes", 0), 64),
        _parse_unsigned(conn.get("orig-packets", 0), 64),
        _parse_unsigned(conn.get("orig-rate", 0), 64),
        _parse_unsigned(conn.get("orig-fasttrack-bytes", 0), 64),
        _parse_unsigned(conn.get("orig-fasttrack-packets", 0), 64),
        _parse_unsigned(conn.get("repl-bytes", 0), 64),
        _parse_unsigned(conn.get("repl-packets", 0), 64),
        _parse_unsigned(conn.get("repl-rate", 0), 64),
        _parse_unsigned(conn.get("repl-fasttrack-bytes", 0), 64),
        _parse_unsigned(conn.get("repl-fasttrack-packets", 0), 64),
        tcp_state,
        _parse_timeout(conn.get("timeout", "0")),
    )
    addresses = (src_ip, dst_ip, reply_src_ip, reply_dst_ip)
    metadata = tuple(
        _create_metadata(address, current_time, values)
        for address, values in zip(addresses, geoip.lookup_addresses(*addresses), strict=True)
    )
    return ConnectionSnapshot(connection, metric, metadata)
