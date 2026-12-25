import os
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import verify_setup


class VerifySetupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.app_module = SimpleNamespace(
            CLICKHOUSE_HOST="clickhouse",
            CLICKHOUSE_PORT=9000,
            CLICKHOUSE_USER="metric",
            CLICKHOUSE_PASSWORD="secret",
            CLICKHOUSE_TABLE="connections",
        )

    @patch("verify_setup.importlib.import_module")
    def test_load_app_sets_database_before_import(self, import_module: Mock) -> None:
        import_module.return_value = self.app_module
        with patch.dict(os.environ, {}, clear=True):
            result = verify_setup.load_app_for_database("mikrotik_verify_test")
            self.assertEqual(os.environ["CLICKHOUSE_DB"], "mikrotik_verify_test")
            self.assertEqual(os.environ["CLICKHOUSE_TABLE"], "mikrotik_connections")
        self.assertIs(result, self.app_module)
        import_module.assert_called_once_with("app")

    @patch("verify_setup.subprocess.Popen")
    def test_child_receives_same_database(self, popen: Mock) -> None:
        process = popen.return_value
        process.wait.side_effect = [subprocess.TimeoutExpired("app.py", 1), 0]
        process.poll.return_value = None
        verify_setup.run_application("mikrotik_verify_test", 1)
        child_environment = popen.call_args.kwargs["env"]
        self.assertEqual(child_environment["CLICKHOUSE_DB"], "mikrotik_verify_test")
        self.assertEqual(child_environment["CLICKHOUSE_TABLE"], "mikrotik_connections")
        process.terminate.assert_called_once_with()
        self.assertEqual(process.wait.call_args_list, [call(timeout=1), call(timeout=5)])

    @patch("verify_setup.subprocess.Popen")
    def test_child_early_exit_fails(self, popen: Mock) -> None:
        popen.return_value.wait.return_value = 2
        popen.return_value.poll.return_value = 2
        with self.assertRaisesRegex(RuntimeError, "exited early with status 2"):
            verify_setup.run_application("mikrotik_verify_test", 1)

    @patch("verify_setup.subprocess.Popen")
    def test_interrupt_stops_child(self, popen: Mock) -> None:
        process = popen.return_value
        process.wait.side_effect = [KeyboardInterrupt, 0]
        process.poll.return_value = None
        with self.assertRaises(KeyboardInterrupt):
            verify_setup.run_application("mikrotik_verify_test", 1)
        process.terminate.assert_called_once_with()

    @patch("verify_setup.drop_test_database")
    @patch("verify_setup.get_row_count", return_value=4)
    @patch("verify_setup.run_application")
    @patch("verify_setup.create_test_database")
    @patch("verify_setup.wait_for_clickhouse", return_value=True)
    @patch("verify_setup.load_app_for_database")
    @patch("verify_setup.generate_test_database_name", return_value="mikrotik_verify_owned")
    def test_success_uses_and_cleans_only_owned_database(self, generate_name: Mock, load_app: Mock, wait: Mock, create_database: Mock, run_application: Mock, get_row_count: Mock, drop_database: Mock) -> None:
        load_app.return_value = self.app_module
        result = verify_setup.run_test(runtime_seconds=1)
        self.assertEqual(result, 0)
        create_database.assert_called_once_with(self.app_module, "mikrotik_verify_owned")
        run_application.assert_called_once_with("mikrotik_verify_owned", 1)
        get_row_count.assert_called_once_with(self.app_module, "mikrotik_verify_owned")
        drop_database.assert_called_once_with(self.app_module, "mikrotik_verify_owned")

    @patch("verify_setup.drop_test_database")
    @patch("verify_setup.run_application")
    @patch("verify_setup.create_test_database", side_effect=RuntimeError("database exists"))
    @patch("verify_setup.wait_for_clickhouse", return_value=True)
    @patch("verify_setup.load_app_for_database")
    @patch("verify_setup.generate_test_database_name", return_value="mikrotik_verify_collision")
    def test_collision_aborts_without_running_or_dropping(self, generate_name: Mock, load_app: Mock, wait: Mock, create_database: Mock, run_application: Mock, drop_database: Mock) -> None:
        load_app.return_value = self.app_module
        result = verify_setup.run_test(runtime_seconds=1)
        self.assertEqual(result, 1)
        run_application.assert_not_called()
        drop_database.assert_not_called()

    @patch("verify_setup.drop_test_database")
    @patch("verify_setup.get_row_count", return_value=0)
    @patch("verify_setup.run_application")
    @patch("verify_setup.create_test_database")
    @patch("verify_setup.wait_for_clickhouse", return_value=True)
    @patch("verify_setup.load_app_for_database")
    @patch("verify_setup.generate_test_database_name", return_value="mikrotik_verify_empty")
    def test_empty_result_fails_and_cleans_database(self, generate_name: Mock, load_app: Mock, wait: Mock, create_database: Mock, run_application: Mock, get_row_count: Mock, drop_database: Mock) -> None:
        load_app.return_value = self.app_module
        result = verify_setup.run_test(runtime_seconds=1)
        self.assertEqual(result, 1)
        drop_database.assert_called_once_with(self.app_module, "mikrotik_verify_empty")

    @patch("verify_setup.drop_test_database", side_effect=RuntimeError("cleanup failed"))
    @patch("verify_setup.get_row_count", return_value=4)
    @patch("verify_setup.run_application")
    @patch("verify_setup.create_test_database")
    @patch("verify_setup.wait_for_clickhouse", return_value=True)
    @patch("verify_setup.load_app_for_database")
    @patch("verify_setup.generate_test_database_name", return_value="mikrotik_verify_cleanup")
    def test_cleanup_failure_returns_failure(self, generate_name: Mock, load_app: Mock, wait: Mock, create_database: Mock, run_application: Mock, get_row_count: Mock, drop_database: Mock) -> None:
        load_app.return_value = self.app_module
        result = verify_setup.run_test(runtime_seconds=1)
        self.assertEqual(result, 1)

    @patch("verify_setup.Client")
    def test_database_commands_target_only_supplied_database(self, client_class: Mock) -> None:
        client = client_class.return_value
        verify_setup.create_test_database(self.app_module, "mikrotik_verify_owned")
        verify_setup.drop_test_database(self.app_module, "mikrotik_verify_owned")
        self.assertEqual(client.execute.call_args_list, [call("CREATE DATABASE mikrotik_verify_owned"), call("DROP DATABASE mikrotik_verify_owned")])


if __name__ == "__main__":
    unittest.main()
