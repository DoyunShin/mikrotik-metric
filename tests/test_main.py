import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from src import main
from src.storage import StorageCache


class StartupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(patch.object(main, "load_settings"))
        self.enterContext(patch.object(main, "initialize_database"))
        self.geoip = self.enterContext(patch.object(main, "GeoIP")).return_value
        self.client = self.enterContext(patch.object(main, "create_client")).return_value
        self.start = self.enterContext(patch.object(main.roul.thread, "start"))

    def test_initialization_failure_stops_collection(self) -> None:
        for failure in ("load_geoip_db", "update_asn"):
            with self.subTest(failure=failure):
                self.geoip.reset_mock(side_effect=True)
                getattr(self.geoip, failure).side_effect = RuntimeError("unavailable")
                with self.assertRaisesRegex(SystemExit, "unavailable"):
                    main.main()
                self.start.assert_not_called()
                self.geoip.close.assert_called_once()

    def test_scheduler_rejection_stops_startup(self) -> None:
        self.start.return_value = False
        with self.assertRaisesRegex(SystemExit, "scheduler"):
            main.main()
        self.client.close.assert_called_once()

    def test_shutdown_stops_collection_and_closes_readers(self) -> None:
        self.geoip.refresh_databases.side_effect = KeyboardInterrupt
        with patch.object(main.roul.thread, "stop") as stop, self.assertRaises(KeyboardInterrupt):
            main.main()
        stop.assert_called_once_with("scrape_and_push")
        self.client.close.assert_called_once()
        self.geoip.close.assert_called_once()

    def test_scheduler_reuses_one_storage_cache(self) -> None:
        self.geoip.refresh_databases.side_effect = KeyboardInterrupt
        with patch.object(main.roul.thread, "stop"), self.assertRaises(KeyboardInterrupt):
            main.main()
        self.assertIsInstance(self.start.call_args.args[-1], StorageCache)
