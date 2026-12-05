"""Read-only Scapy interface discovery; no capture readiness probes."""
import errno
import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from api.schemas import APIError, APIErrorResponse, InterfacesResponse, NetworkInterface

logger = logging.getLogger(__name__)
router = APIRouter(tags=["interfaces"])


def interface_provider():
    # Keep optional capture dependencies out of application startup and health.
    from capture import live_capture
    return live_capture


def discovery_error(exc: Exception) -> JSONResponse:
    if (isinstance(exc, PermissionError)
            or isinstance(exc, OSError) and (
                exc.errno in (errno.EACCES, errno.EPERM)
                or getattr(exc, "winerror", None) == 5)):
        status = 403
        error = APIError(
            code="INTERFACE_PERMISSION_DENIED",
            message="Permission denied while discovering network interfaces.",
            suggested_action="Check account permissions and Npcap access restrictions.",
        )
    elif any(marker in str(exc).lower() for marker in (
        "requires npcap", "npcap is not installed", "winpcap is not installed",
        "npcap is unavailable", "npcap not available",
    )) or (isinstance(exc, (OSError, ImportError))
           and any(dll in str(exc).lower() for dll in ("wpcap.dll", "packet.dll"))):
        status = 503
        error = APIError(
            code="NPCAP_UNAVAILABLE",
            message="The packet capture provider is unavailable.",
            suggested_action="Check the Npcap installation and restart the API after repairing it.",
        )
    else:
        status = 503
        error = APIError(
            code="INTERFACE_DISCOVERY_FAILED",
            message="Network interface discovery could not be completed.",
            suggested_action="Check the API logs and network interface configuration, then retry.",
            retryable=True,
        )
    return JSONResponse(status_code=status, content=APIErrorResponse(error=error).model_dump())


@router.get(
    "/interfaces", response_model=InterfacesResponse,
    responses={403: {"model": APIErrorResponse}, 503: {"model": APIErrorResponse}},
    description="List Scapy-visible interfaces. A default selection or provider label does not verify capture readiness.",
)
def get_interfaces():
    try:
        provider = interface_provider()
        names = provider.list_interfaces()
        if not isinstance(names, (list, tuple)) or any(
            not isinstance(name, str) or not name.strip() for name in names
        ):
            raise ValueError("Interface provider returned an invalid inventory")
        # Empty discovery is valid; never synthesize an adapter from conf.iface.
        default = provider.default_interface() if names else None
        return InterfacesResponse(interfaces=[
            NetworkInterface(
                name=name, display_label=provider.interface_label(name),
                is_default=name == default,
            ) for name in dict.fromkeys(names)
        ])
    except Exception as exc:
        logger.exception("Network interface discovery failed")
        return discovery_error(exc)
