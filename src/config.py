import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Settings:
    router_host: str
    api_mode: str
    api_port: int
    api_user: str
    api_password: str = field(repr=False)
    verify_ssl: bool
    scrape_interval: int
    clickhouse_host: str
    clickhouse_port: int
    clickhouse_user: str
    clickhouse_password: str = field(repr=False)
    clickhouse_db: str
    geoip_db_dir: Path
    user_agent: str
    maxmind_auth: tuple[str, str] | None = field(repr=False)


def _load_dotenv() -> None:
    try:
        with open(".env", encoding="utf-8") as source:
            for line in source:
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip("'").strip('"'))
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        print(f"Warning: Failed to load .env file: {exc}", file=sys.stderr)


def _maxmind_credentials() -> tuple[str, str] | None:
    account_id = os.getenv("MAXMIND_ACCOUNT_ID", "").strip()
    license_key = os.getenv("MAXMIND_LICENSE_KEY", "").strip()
    if not account_id and not license_key:
        return None
    if not (account_id.isascii() and account_id.isdecimal() and license_key):
        raise ValueError("Set both a numeric MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY, or leave both empty")
    return account_id, license_key


def _router_endpoint(mode: str) -> tuple[str, int]:
    ports = {"rest": 443, "api": 8728, "api-ssl": 8729}
    if mode not in ports:
        raise ValueError("MIKROTIK_API_MODE must be rest, api or api-ssl")
    address = os.getenv("MIKROTIK_ROUTER_IP", "192.168.90.1").strip()
    if address.count(":") > 1 and not address.startswith("["):
        address = f"[{address}]"
    endpoint = urlsplit(f"//{address}")
    if not endpoint.hostname or endpoint.username is not None or endpoint.path or endpoint.query or endpoint.fragment:
        raise ValueError("MIKROTIK_ROUTER_IP must be a router hostname or IP address")
    override = os.getenv("MIKROTIK_API_PORT", "").strip()
    port = int(override) if override else endpoint.port
    if port is None:
        port = ports[mode]
    if not 1 <= port <= 65535:
        raise ValueError("MIKROTIK_API_PORT must be between 1 and 65535")
    return endpoint.hostname, port


def _verify_ssl(mode: str) -> bool:
    value = os.getenv("MIKROTIK_VERIFY_SSL", "").strip().lower()
    if not value:
        return mode == "api-ssl"
    if value in ("true", "1", "t"):
        return True
    if value in ("false", "0", "f"):
        return False
    raise ValueError("MIKROTIK_VERIFY_SSL must be true or false")


def load_settings() -> Settings:
    """Read collector configuration from the environment and optional .env file.

    Returns:
        Settings with runtime environment values taking precedence.
    """
    _load_dotenv()
    mode = os.getenv("MIKROTIK_API_MODE", "").strip().lower() or "rest"
    host, port = _router_endpoint(mode)
    interval = int(os.getenv("SCRAPE_INTERVAL", "10"))
    if not 1 <= interval < 2 ** 32:
        raise ValueError("SCRAPE_INTERVAL must be a positive UInt32 number of seconds")
    return Settings(
        router_host=host,
        api_mode=mode,
        api_port=port,
        api_user=os.getenv("MIKROTIK_API_USER", "api_user"),
        api_password=os.getenv("MIKROTIK_API_PASSWORD", "your_password"),
        verify_ssl=_verify_ssl(mode),
        scrape_interval=interval,
        clickhouse_host=os.getenv("CLICKHOUSE_HOST", "localhost"),
        clickhouse_port=int(os.getenv("CLICKHOUSE_PORT", "9000")),
        clickhouse_user=os.getenv("CLICKHOUSE_USER", "default"),
        clickhouse_password=os.getenv("CLICKHOUSE_PASSWORD", ""),
        clickhouse_db=os.getenv("CLICKHOUSE_DB", "mikro_traffic"),
        geoip_db_dir=Path(os.getenv("GEOIP_DB_DIR", ".")),
        maxmind_auth=_maxmind_credentials(),
        user_agent=os.getenv("UA", "MikrotikTrafficScraper - yourmail@orgdomain.net"),
    )
