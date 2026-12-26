import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    api_base_url: str
    api_user: str
    api_password: str = field(repr=False)
    verify_ssl: bool
    scrape_interval: int
    clickhouse_host: str
    clickhouse_port: int
    clickhouse_user: str
    clickhouse_password: str = field(repr=False)
    clickhouse_db: str
    clickhouse_table: str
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


def load_settings() -> Settings:
    """Read collector configuration from the environment and optional .env file.

    Returns:
        Settings with runtime environment values taking precedence.
    """
    _load_dotenv()
    router_ip = os.getenv("MIKROTIK_ROUTER_IP", "192.168.90.1")
    return Settings(
        api_base_url=f"https://{router_ip}/rest",
        api_user=os.getenv("MIKROTIK_API_USER", "api_user"),
        api_password=os.getenv("MIKROTIK_API_PASSWORD", "your_password"),
        verify_ssl=os.getenv("MIKROTIK_VERIFY_SSL", "False").lower() in ("true", "1", "t"),
        scrape_interval=int(os.getenv("SCRAPE_INTERVAL", "10")),
        clickhouse_host=os.getenv("CLICKHOUSE_HOST", "localhost"),
        clickhouse_port=int(os.getenv("CLICKHOUSE_PORT", "9000")),
        clickhouse_user=os.getenv("CLICKHOUSE_USER", "default"),
        clickhouse_password=os.getenv("CLICKHOUSE_PASSWORD", ""),
        clickhouse_db=os.getenv("CLICKHOUSE_DB", "mikro_traffic"),
        clickhouse_table=os.getenv("CLICKHOUSE_TABLE", "mikrotik_connections"),
        geoip_db_dir=Path(os.getenv("GEOIP_DB_DIR", ".")),
        maxmind_auth=_maxmind_credentials(),
        user_agent=os.getenv("UA", "MikrotikTrafficScraper - yourmail@orgdomain.net"),
    )
