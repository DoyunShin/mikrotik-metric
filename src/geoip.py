import sys
import threading
import time
from functools import lru_cache
from pathlib import Path

import geoip2.database
import roul.asn
from geoip2.errors import AddressNotFoundError


class GeoIP:
    """Keep GeoIP readers and ASN data consistent across a connection's lookups."""

    def __init__(self, directory: Path, user_agent: str) -> None:
        """Set up lookup state.

        Args:
            directory: Directory containing the GeoLite2 databases.
            user_agent: Contact information for ASN feed requests.
        """
        self.directory = directory
        self.user_agent = user_agent
        self.country_reader: geoip2.database.Reader | None = None
        self.city_reader: geoip2.database.Reader | None = None
        self.asn_names = roul.asn.ASNS
        self.asn_table = roul.asn.TABLE_IPV4
        self._lock = threading.Lock()
        self._cached_lookup = lru_cache(maxsize=16384)(self._lookup)

    def load_geoip_db(self) -> None:
        """Replace both readers after opening both databases successfully.

        Returns:
            None. Replaced readers are closed after the swap.
        """
        country = geoip2.database.Reader(self.directory / "GeoLite2-Country.mmdb")
        try:
            city = geoip2.database.Reader(self.directory / "GeoLite2-City.mmdb")
        except Exception:
            country.close()
            raise

        with self._lock:
            previous = (self.country_reader, self.city_reader)
            self.country_reader, self.city_reader = country, city
            self._cached_lookup.cache_clear()
        self._close_readers(*previous)

    def close(self) -> None:
        """Release the active readers and cached lookup results.

        Returns:
            None. Repeated calls are safe.
        """
        with self._lock:
            previous = (self.country_reader, self.city_reader)
            self.country_reader = self.city_reader = None
            self._cached_lookup.cache_clear()
        self._close_readers(*previous)

    @staticmethod
    def _close_readers(*readers: geoip2.database.Reader | None) -> None:
        for reader in readers:
            if reader is not None:
                try:
                    reader.close()
                except Exception as exc:
                    print(f"Error closing GeoIP reader: {exc}", file=sys.stderr)

    def update_asn(self) -> None:
        """Publish the validated ASN feed to the collector.

        Returns:
            None. Failed updates leave the previous snapshot available.
        """
        roul.asn.UA = self.user_agent
        roul.asn.update()
        with self._lock:
            self.asn_names, self.asn_table = roul.asn.ASNS, roul.asn.TABLE_IPV4
            self._cached_lookup.cache_clear()

    def refresh_databases(self) -> None:
        """Refresh each data source daily.

        Returns:
            None. Runs for the lifetime of the collector.
        """
        while True:
            time.sleep(86400)
            for refresh in (self.load_geoip_db, self.update_asn):
                try:
                    refresh()
                except Exception as exc:
                    print(f"Error refreshing {refresh.__name__}: {exc}", file=sys.stderr)

    def lookup_addresses(self, *addresses: str) -> tuple[dict[str, str | int | float], ...]:
        """Look up a connection's addresses against one snapshot.

        Args:
            addresses: IPv4 addresses in record order.

        Returns:
            Geographic and ASN fields in the same order.
        """
        with self._lock:
            return tuple(self._cached_lookup(address) for address in addresses)

    def _lookup(self, ipaddr: str) -> dict[str, str | int | float]:
        if self.city_reader is None:
            raise RuntimeError("GeoIP databases have not been loaded")
        try:
            city = self.city_reader.city(ipaddr)
        except AddressNotFoundError:
            city = None

        try:
            asn = self.asn_table.search_best(ipaddr)
            asn_name = self.asn_names[asn]
        except (ValueError, KeyError):
            asn = 0
            asn_name = ""

        return {
            "asn": asn,
            "asn_name": asn_name or "",
            "country": (city.registered_country.iso_code or "")[:2] if city else "",
            "country_name": (city.registered_country.name or "") if city else "",
            "city": (city.city.name or "") if city else "",
            "latitude": int((city.location.latitude or 0) * 1000) if city else 0,
            "longitude": int((city.location.longitude or 0) * 1000) if city else 0,
        }
