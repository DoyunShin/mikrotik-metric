import requests

from ..config import Settings


class RestClient:
    """Fetch RouterOS firewall connections over HTTPS."""

    def __init__(self, settings: Settings) -> None:
        """Configure the REST endpoint and session.

        Args:
            settings: Router address, authentication, and TLS options.
        """
        host = settings.router_host
        if ":" in host:
            host = f"[{host}]"
        port = "" if settings.api_port == 443 else f":{settings.api_port}"
        self.url = f"https://{host}{port}/rest/ip/firewall/connection"
        self.session = requests.Session()
        self.session.auth = (settings.api_user, settings.api_password)
        self.verify_ssl = settings.verify_ssl

    def fetch_connections(self) -> list[dict]:
        """Fetch the current firewall connection table.

        Returns:
            Connection records from the RouterOS REST API.
        """
        response = self.session.get(self.url, verify=self.verify_ssl, timeout=30)
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        """Release the HTTP connection pool.

        Returns:
            None.
        """
        self.session.close()
