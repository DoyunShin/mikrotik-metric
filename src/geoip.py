import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

import roul.asn
import roul.geolite


class GeoIP:
    """Keep the GeoIP reader and ASN data consistent across a connection's lookups."""

    def __init__(self, directory: Path, user_agent: str, maxmind_auth: tuple[str, str] | None = None) -> None:
        """Set up lookup state.

        Args:
            directory: Directory containing GeoLite2-City.mmdb.
            user_agent: Contact information for ASN feed requests.
            maxmind_auth: Optional MaxMind account ID and license key.
        """
        self.directory = directory
        self.user_agent = user_agent
        self._maxmind_auth = maxmind_auth
        self.city_reader: roul.geolite.Database | None = None
        self.asn_names = roul.asn.ASNS
        self.asn_table = roul.asn.TABLE_IPV4
        self._lock = threading.RLock()
        self._cached_lookup = lru_cache(maxsize=16384)(self._lookup)

    def load_geoip_db(self) -> None:
        """Open the City database before replacing the current reader.

        Returns:
            None. Failed loads keep the previous reader and cache.
        """
        path = self.directory / "GeoLite2-City.mmdb"
        if self._maxmind_auth:
            account_id, license_key = self._maxmind_auth
            # load checks immediately. Stop its daily worker so our refresh owns cache invalidation.
            updater = roul.geolite.load(
                path, edition="GeoLite2-City", account_id=account_id, license_key=license_key
            )
            updater.close()
        reader = roul.geolite.load(path, edition="GeoLite2-City")
        self._replace_reader(reader)

    def close(self) -> None:
        """Release the active reader and cached lookup results.

        Returns:
            None. Repeated calls are safe.
        """
        self._replace_reader(None)

    def _replace_reader(self, reader: roul.geolite.Database | None) -> None:
        with self._lock:
            previous = self.city_reader
            self.city_reader = reader
            self._cached_lookup.cache_clear()
        if previous is not None:
            try:
                previous.close()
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

    @contextmanager
    def hold_snapshot(self) -> Iterator[None]:
        """Keep all lookups in a poll on the same database versions.

        Yields:
            None. Reader and ASN replacements wait until the poll is converted.
        """
        with self._lock:
            yield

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
            raise RuntimeError("GeoIP database has not been loaded")
        record = self.city_reader.lookup(ipaddr) or {}
        country = record.get("registered_country", {})
        location = record.get("location", {})

        try:
            asn = self.asn_table.search_best(ipaddr)
            asn_name = self.asn_names[asn]
        except (ValueError, KeyError):
            asn = 0
            asn_name = ""

        return {
            "asn": asn,
            "asn_name": asn_name or "",
            "country": (country.get("iso_code") or "")[:2],
            "country_name": country.get("names", {}).get("en") or "",
            "city": record.get("city", {}).get("names", {}).get("en") or "",
            "latitude": int((location.get("latitude") or 0) * 1000),
            "longitude": int((location.get("longitude") or 0) * 1000),
        }
