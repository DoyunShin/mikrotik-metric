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
