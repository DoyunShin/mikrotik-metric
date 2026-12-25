import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import geoip2.database
import roul.asn
from geoip2.errors import AddressNotFoundError
from roul.ip.prefix import PrefixTable

from src.geoip import GeoIP


class GeoIPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(patch.object(roul.asn, "UA", "test"))
        self.geoip = GeoIP(Path("."), "test")
        self.geoip.country_reader = Mock()
        self.geoip.city_reader = Mock()
        self.geoip.city_reader.city.side_effect = AddressNotFoundError("No match")

    def test_close_releases_readers_once_and_clears_cache(self) -> None:
        readers = self.geoip.country_reader, self.geoip.city_reader
        self.geoip.lookup_addresses("1.1.1.1")
        self.geoip.close()
        self.geoip.close()
        for reader in readers:
            reader.close.assert_called_once()
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 0)

    def test_geoip_refresh(self) -> None:
        old = self.geoip.country_reader, self.geoip.city_reader
        self.geoip.lookup_addresses("1.1.1.1")
        partial = Mock()
        with patch.object(geoip2.database, "Reader", side_effect=[partial, OSError()]):
            with self.assertRaises(OSError):
                self.geoip.load_geoip_db()
        partial.close.assert_called_once()
        self.assertEqual((self.geoip.country_reader, self.geoip.city_reader), old)
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 1)
        with patch.object(geoip2.database, "Reader", side_effect=[Mock(), Mock()]):
            self.geoip.load_geoip_db()
        for reader in old:
            reader.close.assert_called_once()
        self.assertEqual(self.geoip._cached_lookup.cache_info().currsize, 0)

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
