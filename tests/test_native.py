import io
import os
import ssl
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from unittest.mock import MagicMock, patch

from src.config import load_settings
from src.mikrotik import create_client, native


def encode_length(length: int) -> bytes:
    """Encode a word length independently from the production client."""
    if length < 0x80:
        return bytes([length])
    if length >= 0x4000:
        raise AssertionError("Fixture word is too large")
    return (length | 0x8000).to_bytes(2, "big")


def encode_sentence(*words: str) -> bytes:
    """Encode a complete RouterOS sentence."""
    output = bytearray()
    for word in words:
        payload = word.encode()
        output.extend(encode_length(len(payload)))
        output.extend(payload)
    output.append(0)
    return bytes(output)


def decode_sentences(payload: bytes) -> list[list[str]]:
    """Decode client output for assertions without using production helpers."""
    sentences: list[list[str]] = []
    sentence: list[str] = []
    stream = io.BytesIO(payload)
    while marker := stream.read(1):
        first = marker[0]
        if first == 0:
            sentences.append(sentence)
            sentence = []
            continue
        if first < 0x80:
            length = first
        elif first < 0xC0:
            length = ((first & 0x3F) << 8) | stream.read(1)[0]
        else:
            raise AssertionError("Unexpected large fixture word")
        word = stream.read(length)
        if len(word) != length:
            raise AssertionError("Truncated client output")
        sentence.append(word.decode())
    if sentence:
        raise AssertionError("Unterminated client sentence")
    return sentences


def make_socket(*reply_sentences: tuple[str, ...], trailing: bytes = b"") -> MagicMock:
    """Build a socket mock with a fixed RouterOS response stream."""
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.reader = io.BytesIO(
        b"".join(encode_sentence(*sentence) for sentence in reply_sentences) + trailing
    )
    connection.makefile.return_value = connection.reader
    return connection


class NativeClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(redirect_stderr(io.StringIO()))
        environment = {
            "MIKROTIK_API_MODE": "api",
            "MIKROTIK_ROUTER_IP": "192.0.2.1",
            "MIKROTIK_API_PORT": "18728",
            "MIKROTIK_API_USER": "collector",
            "MIKROTIK_API_PASSWORD": "private-password",
        }
        with patch.dict(os.environ, environment, clear=True), patch("src.config._load_dotenv"):
            self.settings = load_settings()

    def test_login_once_reuses_connection_and_requests_required_properties(self) -> None:
        connection = make_socket(
            ("!done",),
            ("!re", "=.id=*1", "=src-address=10.0.0.1:1234", "=comment=a=b"),
            ("!empty",),
            ("!done",),
            ("!re", "=.id=*2"),
            ("!done",),
        )
        with patch.object(native.socket, "create_connection", return_value=connection) as connect:
            client = native.NativeClient(self.settings)
            first = client.fetch_connections()
            second = client.fetch_connections()

        self.assertEqual(first, [{".id": "*1", "src-address": "10.0.0.1:1234", "comment": "a=b"}])
        self.assertEqual(second, [{".id": "*2"}])
        connect.assert_called_once_with(("192.0.2.1", 18728), timeout=30)
        sent = decode_sentences(b"".join(item.args[0] for item in connection.sendall.call_args_list))
        self.assertEqual(sent[0], ["/login", "=name=collector", "=password=private-password"])
        self.assertEqual([sentence[0] for sentence in sent], ["/login", "/ip/firewall/connection/print", "/ip/firewall/connection/print"])
        self.assertEqual(sent[1][1].split("=", 2)[:2], ["", ".proplist"])
        requested = sent[1][1].split("=", 2)[2].split(",")
        for field in (".id", "src-address", "reply-dst-address", "orig-bytes", "repl-rate", "timeout"):
            self.assertIn(field, requested)

    def test_api_ssl_verifies_before_sending_credentials(self) -> None:
        settings = replace(self.settings, api_mode="api-ssl", verify_ssl=True)
        socket = make_socket()
        tls = make_socket(("!done",), ("!done",))
        with patch.object(native.socket, "create_connection", return_value=socket), patch.object(ssl, "create_default_context") as context:
            context.return_value.wrap_socket.return_value = tls
            client = create_client(settings)
            self.addCleanup(client.close)
            self.assertEqual(client.fetch_connections(), [])
            context.return_value.wrap_socket.assert_called_once_with(socket, server_hostname=settings.router_host)
            socket.sendall.assert_not_called()
            self.assertEqual(tls.sendall.call_count, 2)

    def test_certificate_rejection_closes_socket_without_login(self) -> None:
        settings = replace(self.settings, api_mode="api-ssl", verify_ssl=True)
        socket = make_socket()
        with patch.object(native.socket, "create_connection", return_value=socket), patch.object(ssl, "create_default_context") as context:
            context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError()
            with self.assertRaises(ssl.SSLCertVerificationError):
                create_client(settings).fetch_connections()
            socket.sendall.assert_not_called()
            socket.__exit__.assert_called_once()

    def test_close_releases_stream_and_socket(self) -> None:
        connection = make_socket(("!done",), ("!done",))
        with patch.object(native.socket, "create_connection", return_value=connection):
            client = native.NativeClient(self.settings)
            client.fetch_connections()
            client.close()
            client.close()
        self.assertTrue(connection.reader.closed)
        connection.__exit__.assert_called_once()

    def test_empty_reply_returns_empty_list(self) -> None:
        connection = make_socket(("!done",), ("!empty",), ("!done",))
        with patch.object(native.socket, "create_connection", return_value=connection):
            client = native.NativeClient(self.settings)
            self.assertEqual(client.fetch_connections(), [])

    def test_router_errors_do_not_expose_credentials(self) -> None:
        cases = [
            (("!trap", "=message=bad private-password login"), ("!done",)),
            (("!done",), ("!trap", "=message=bad private-password request"), ("!done",)),
            (("!done",), ("!fatal", "=message=closing")),
            (("!done", "=ret=challenge"),),
        ]
        for replies in cases:
            with self.subTest(reply=replies[-1][0]):
                connection = make_socket(*replies)
                with patch.object(native.socket, "create_connection", return_value=connection):
                    client = native.NativeClient(self.settings)
                    with self.assertRaises(native.NativeError) as error:
                        client.fetch_connections()
                self.assertNotIn("private-password", str(error.exception))
                self.assertNotIn("private-password", repr(error.exception))

    def test_disconnect_discards_partial_reply_and_next_fetch_reconnects(self) -> None:
        first = make_socket(("!done",), ("!re", "=.id=*partial"))
        second = make_socket(("!done",), ("!re", "=.id=*complete"), ("!done",))
        with patch.object(native.socket, "create_connection", side_effect=[first, second]) as connect:
            client = native.NativeClient(self.settings)
            with self.assertRaises(ConnectionError):
                client.fetch_connections()
            self.assertEqual(client.fetch_connections(), [{".id": "*complete"}])
        self.assertEqual(connect.call_count, 2)
        first.__exit__.assert_called_once()

    def test_rejects_reserved_and_oversized_word_lengths(self) -> None:
        for malformed in (b"\xf8", b"\xf0\xff\xff\xff\xff"):
            with self.subTest(payload=malformed.hex()):
                connection = make_socket(("!done",), trailing=malformed)
                with patch.object(native.socket, "create_connection", return_value=connection):
                    client = native.NativeClient(self.settings)
                    with self.assertRaises(native.NativeError):
                        client.fetch_connections()


if __name__ == "__main__":
    unittest.main()
