import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import roul.asn
import roul.geolite
from roul.ip.prefix import PrefixTable

from src.geoip import GeoIP


class GeoIPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(patch.object(roul.asn, "UA", "test"))
        self.geoip = GeoIP(Path("."), "test")
        self.geoip.city_reader = Mock()
        self.geoip.city_reader.lookup.return_value = None

    def test_city_record_uses_registered_country_and_english_names(self) -> None:
        self.geoip.city_reader.lookup.return_value = {
            "country": {"iso_code": "US"},
            "registered_country": {"iso_code": "KR", "names": {"en": "South Korea"}},
            "city": {"names": {"en": "Seoul"}},
            "location": {"latitude": 37.5665, "longitude": 126.9784},
        }
        result, = self.geoip.lookup_addresses("1.1.1.1")
        self.assertEqual(result["country"], "KR")
        self.assertEqual(result["country_name"], "South Korea")
        self.assertEqual(result["city"], "Seoul")
        self.assertEqual((result["latitude"], result["longitude"]), (37566, 126978))

    def test_missing_city_fields(self) -> None:
        self.geoip.city_reader.lookup.side_effect = [None, {"registered_country": {"iso_code": "AU"}}]
        missing, partial = self.geoip.lookup_addresses("10.0.0.1", "1.1.1.1")
        self.assertEqual(missing["country"], "")
        self.assertEqual(partial["country"], "AU")
        for result in (missing, partial):
            self.assertEqual((result["country_name"], result["city"]), ("", ""))
            self.assertEqual((result["latitude"], result["longitude"]), (0, 0))

    def test_close_releases_reader_once_and_clears_cache(self) -> None:
        reader = self.geoip.city_reader
        self.geoip.lookup_addresses("1.1.1.1")
        self.geoip.close()
        self.geoip.close()
        reader.close.assert_called_once()
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 0)

    def test_geoip_refresh(self) -> None:
        old = self.geoip.city_reader
        self.geoip.lookup_addresses("1.1.1.1")
        with patch.object(roul.geolite, "load", side_effect=ValueError("Invalid MMDB")):
            with self.assertRaises(ValueError):
                self.geoip.load_geoip_db()
        old.close.assert_not_called()
        self.assertIs(self.geoip.city_reader, old)
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 1)
        with patch.object(roul.geolite, "load") as load:
            self.geoip.load_geoip_db()
        load.assert_called_once_with(Path("GeoLite2-City.mmdb"), edition="GeoLite2-City")
        self.assertIs(self.geoip.city_reader, load.return_value)
        old.close.assert_called_once()
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 0)

    def test_download_check_finishes_before_each_reader_swap(self) -> None:
        geoip = GeoIP(Path("geoip"), "test", ("123", "test-key"))
        self.addCleanup(geoip.close)
        path = Path("geoip/GeoLite2-City.mmdb")
        for city in ("Seoul", "Busan"):
            updater = Mock()
            reader = Mock()
            reader.lookup.return_value = {"city": {"names": {"en": city}}}

            def load_database(filename: Path, **options: str) -> Mock:
                self.assertEqual(filename, path)
                if "account_id" in options:
                    self.assertEqual((options["account_id"], options["license_key"]), ("123", "test-key"))
                    return updater
                updater.close.assert_called_once()
                return reader

            with patch.object(roul.geolite, "load", side_effect=load_database):
                geoip.load_geoip_db()
            self.assertEqual(geoip.lookup_addresses("1.1.1.1")[0]["city"], city)

    def test_asn_refresh(self) -> None:
        ip = "1.1.1.1"
        self.geoip.asn_names = {}
        self.geoip.asn_table = PrefixTable(32)
        update = self.enterContext(patch.object(roul.asn, "update"))
        table = PrefixTable(32)
        table.add("1.1.1.0/24", 123)
        self.enterContext(patch.object(roul.asn, "TABLE_IPV4", table))
        self.enterContext(patch.object(roul.asn, "ASNS", {123: "Example"}))
        self.assertEqual(self.geoip.lookup_addresses(ip)[0]["asn"], 0)
        self.geoip.update_asn()
        self.assertEqual(self.geoip.lookup_addresses(ip)[0]["asn"], 123)
        self.assertEqual(self.geoip.lookup_addresses(ip)[0]["asn_name"], "Example")

        update.side_effect = ValueError("Empty ASN data")
        with self.assertRaisesRegex(ValueError, "Empty ASN data"):
            self.geoip.update_asn()
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 1)
        self.assertEqual(self.geoip.lookup_addresses("1.1.1.2")[0]["asn"], 123)
