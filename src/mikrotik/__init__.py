from ..config import Settings
from .native import NativeClient
from .rest import RestClient


def create_client(settings: Settings) -> RestClient | NativeClient:
    """Select the configured RouterOS transport.

    Args:
        settings: Validated collector configuration.

    Returns:
        A client owned by the collection scheduler.
    """
    if settings.api_mode == "rest":
        return RestClient(settings)
    return NativeClient(settings)
