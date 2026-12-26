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
