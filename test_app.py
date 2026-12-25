import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


class ConfigurationTests(unittest.TestCase):
    def test_environment_overrides_dotenv(self) -> None:
        with TemporaryDirectory() as directory:
            Path(directory, ".env").write_text(
                "CLICKHOUSE_HOST=localhost\nCLICKHOUSE_PORT=9010\n", encoding="utf-8"
            )
            env = os.environ.copy()
            env["CLICKHOUSE_HOST"] = "clickhouse"
            env.pop("CLICKHOUSE_PORT", None)
            env["PYTHONPATH"] = os.pathsep.join(map(os.path.abspath, sys.path))
            result = subprocess.run(
                [sys.executable, "-c", "import app; print(app.CLICKHOUSE_HOST, app.CLICKHOUSE_PORT)"],
                cwd=directory, env=env, check=True, capture_output=True, text=True,
            )
            self.assertEqual(result.stdout.strip(), "clickhouse 9010")
