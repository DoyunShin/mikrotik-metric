import os
import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.config import load_settings


class ConfigurationTests(unittest.TestCase):
    def test_environment_overrides_dotenv(self) -> None:
        with TemporaryDirectory() as directory, chdir(directory), patch.dict(os.environ, {}, clear=True):
            Path(".env").write_text("CLICKHOUSE_HOST=localhost\nCLICKHOUSE_PORT=9010\n", encoding="utf-8")
            os.environ["CLICKHOUSE_HOST"] = "clickhouse"
            settings = load_settings()
            self.assertEqual(settings.clickhouse_host, "clickhouse")
            self.assertEqual(settings.clickhouse_port, 9010)

    def test_invalid_scrape_interval(self) -> None:
        for value in ["0", "-1", str(2 ** 32)]:
            with self.subTest(interval=value), patch("src.config._load_dotenv"), patch.dict(os.environ, {"SCRAPE_INTERVAL": value}, clear=True):
                with self.assertRaisesRegex(ValueError, "SCRAPE_INTERVAL"):
                    load_settings()

    def test_maxmind_credentials_from_dotenv_are_private(self) -> None:
        with TemporaryDirectory() as directory, chdir(directory), patch.dict(os.environ, {}, clear=True):
            Path(".env").write_text("MAXMIND_ACCOUNT_ID=123\nMAXMIND_LICENSE_KEY=test-key\n", encoding="utf-8")
            settings = load_settings()
            self.assertEqual(settings.maxmind_auth, ("123", "test-key"))
            self.assertNotIn("test-key", repr(settings))

    def test_maxmind_credentials_are_optional_but_must_be_complete(self) -> None:
        with patch("src.config._load_dotenv"), patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(load_settings().maxmind_auth)
            for account, key in [("123", ""), ("", "test-key"), ("invalid", "test-key")]:
                with self.subTest(account=account):
                    os.environ.update(MAXMIND_ACCOUNT_ID=account, MAXMIND_LICENSE_KEY=key)
                    with self.assertRaisesRegex(ValueError, "MAXMIND_ACCOUNT_ID") as error:
                        load_settings()
                    self.assertNotIn("test-key", str(error.exception))

    def test_router_modes_and_defaults(self) -> None:
        for mode, port, verify in [("", 443, False), ("rest", 443, False), ("api", 8728, False), ("api-ssl", 8729, True)]:
            with self.subTest(mode=mode), patch("src.config._load_dotenv"), patch.dict(os.environ, {}, clear=True):
                os.environ.update(MIKROTIK_API_MODE=mode, MIKROTIK_API_PORT="", MIKROTIK_VERIFY_SSL="")
                settings = load_settings()
                self.assertEqual(settings.api_mode, mode or "rest")
                self.assertEqual(settings.api_port, port)
                self.assertEqual(settings.verify_ssl, verify)

    def test_router_port_override(self) -> None:
        with patch("src.config._load_dotenv"), patch.dict(os.environ, {}, clear=True):
            os.environ["MIKROTIK_ROUTER_IP"] = "router.example.com:8443"
            self.assertEqual(load_settings().api_port, 8443)
            os.environ.update(MIKROTIK_API_MODE="api-ssl", MIKROTIK_API_PORT="18729", MIKROTIK_VERIFY_SSL="false")
            settings = load_settings()
            self.assertEqual((settings.router_host, settings.api_port), ("router.example.com", 18729))
            self.assertFalse(settings.verify_ssl)

    def test_invalid_router_options(self) -> None:
        for key, value in [("MODE", "tcp"), ("PORT", "0"), ("PORT", "65536"), ("PORT", "invalid")]:
            with self.subTest(value=value), patch("src.config._load_dotenv"), patch.dict(os.environ, {}, clear=True):
                os.environ[f"MIKROTIK_API_{key}"] = value
                with self.assertRaises(ValueError):
                    load_settings()
