import socket
import ssl
import sys
from contextlib import ExitStack
from typing import BinaryIO

from ..config import Settings


_PROPERTIES = (
    ".id,protocol,tcp-state,timeout,"
    "src-address,src-port,dst-address,dst-port,"
    "reply-src-address,reply-src-port,reply-dst-address,reply-dst-port,"
    "orig-bytes,orig-packets,orig-rate,orig-fasttrack-bytes,orig-fasttrack-packets,"
    "repl-bytes,repl-packets,repl-rate,repl-fasttrack-bytes,repl-fasttrack-packets"
)
_MAX_WORD = 65535


class NativeError(Exception):
    """A RouterOS command or protocol error that must not be retried."""


def _encode_word(word: str) -> bytes:
    data = word.encode("utf-8")
    size = len(data)
    if size < 0x80:
        prefix = bytes([size])
    elif size < 0x4000:
        prefix = (size | 0x8000).to_bytes(2, "big")
    elif size <= _MAX_WORD:
        prefix = (size | 0xC00000).to_bytes(3, "big")
    else:
        raise NativeError("RouterOS request word too large")
    return prefix + data


def _read_exact(reader: BinaryIO, size: int) -> bytes:
    data = reader.read(size)
    if len(data) != size:
        raise ConnectionError("RouterOS closed the connection")
    return data


def _read_length(reader: BinaryIO) -> int:
    first = _read_exact(reader, 1)[0]
    if first < 0x80:
        return first
    if first < 0xC0:
        size = ((first & 0x3F) << 8) | _read_exact(reader, 1)[0]
        if size >= 0x80:
            return size
    elif first == 0xC0:
        size = int.from_bytes(_read_exact(reader, 2), "big")
        if size >= 0x4000:
            return size
    # Larger prefixes cannot represent a supported connection property.
    raise NativeError("Invalid or oversized RouterOS word")


def _read_sentence(reader: BinaryIO) -> list[str]:
    words = []
    total = 0
    while size := _read_length(reader):
        total += size
        if total > 131072 or len(words) >= 128:
            raise NativeError("Oversized RouterOS sentence")
        try:
            words.append(_read_exact(reader, size).decode("utf-8"))
        except UnicodeDecodeError:
            raise NativeError("Invalid RouterOS response encoding") from None
    if not words:
        raise NativeError("Empty RouterOS sentence")
    return words


def _read_reply(reader: BinaryIO, *, login: bool = False) -> list[dict[str, str]]:
    rows = []
    while True:
        kind, *attributes = _read_sentence(reader)
        if kind in ("!trap", "!fatal"):
            # Router-provided messages may include sensitive request data.
            raise NativeError("RouterOS login rejected" if login else "RouterOS command rejected")
        if kind == "!done":
            if login and any(word.startswith("=ret=") for word in attributes):
                raise NativeError("Legacy RouterOS login is unsupported")
            return rows
        if kind == "!empty" and not login:
            continue
        if kind != "!re" or login:
            raise NativeError("Unexpected RouterOS response")
        row = {}
        for word in attributes:
            key, separator, value = word[1:].partition("=")
            if not word.startswith("=") or not separator or not key:
                raise NativeError("Malformed RouterOS property")
            row[key] = value
        rows.append(row)


class NativeClient:
    """Reuse one authenticated RouterOS socket on the collector thread."""

    def __init__(self, settings: Settings) -> None:
        """Configure a lazy connection.

        Args:
            settings: Router address, authentication, and TLS options.
        """
        self.settings = settings
        self._resources = ExitStack()
        self._connection: tuple[socket.socket, BinaryIO] | None = None
        if settings.api_mode == "api":
            print("Warning: RouterOS API sends credentials without encryption.", file=sys.stderr)
        elif not settings.verify_ssl:
            print("Warning: RouterOS API-SSL certificate verification is disabled.", file=sys.stderr)

    def close(self) -> None:
        """Release the connection and its buffered reader.

        Returns:
            None. The next request opens a new connection.
        """
        self._connection = None
        self._resources.close()

    def _connect(self) -> tuple[socket.socket, BinaryIO]:
        settings = self.settings
        address = (settings.router_host, settings.api_port)
        sock = self._resources.enter_context(socket.create_connection(address, timeout=30))
        if settings.api_mode == "api-ssl":
            context = ssl.create_default_context()
            if not settings.verify_ssl:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            sock = self._resources.enter_context(context.wrap_socket(sock, server_hostname=settings.router_host))
        reader = self._resources.enter_context(sock.makefile("rb"))
        self._send(sock, "/login", f"=name={settings.api_user}", f"=password={settings.api_password}")
        _read_reply(reader, login=True)
        return sock, reader

    @staticmethod
    def _send(sock: socket.socket, *words: str) -> None:
        sock.sendall(b"".join(_encode_word(word) for word in words) + b"\x00")

    def fetch_connections(self) -> list[dict[str, str]]:
        """Read one complete firewall connection snapshot.

        Returns:
            RouterOS properties keyed by their original names.

        Raises:
            NativeError: The router rejected a command or sent malformed data.
            OSError: The connection failed before the complete reply arrived.
        """
        try:
            if self._connection is None:
                self._connection = self._connect()
            sock, reader = self._connection
            self._send(sock, "/ip/firewall/connection/print", f"=.proplist={_PROPERTIES}")
            return _read_reply(reader)
        except Exception:
            self.close()
            raise
