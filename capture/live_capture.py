"""Optional live capture helpers. Requires Npcap on Windows and suitable privileges."""
from pathlib import Path
from scapy.all import sniff, wrpcap, get_if_list, conf
from scapy.interfaces import resolve_iface
import ipaddress

def list_interfaces():
    """Return Scapy-visible capture interfaces."""
    return get_if_list()

def default_interface():
    """Prefer an up, addressed interface on the default route. Never probe."""
    try:
        available = list_interfaces()
        # Route-table lookup only; no network request is made.
        routed = str(resolve_iface(conf.route.route('0.0.0.0')[0]).network_name)
        candidates = []
        for name in available:
            iface = resolve_iface(name)
            ips = [ipaddress.ip_address(ip.split('%')[0]) for values in iface.ips.values() for ip in values]
            # Scapy's provider is_valid uses Npcap's UP flag on Windows.
            usable = iface.is_valid() and any(not (ip.is_loopback or ip.is_link_local or ip.is_unspecified) for ip in ips)
            if usable:
                candidates.append(name)
        if routed in candidates:
            return routed
        if candidates:
            return candidates[0]
        configured = str(conf.iface)
        return configured if configured in available else (available[0] if available else None)
    except Exception:
        try:
            return str(conf.iface)
        except Exception:
            return None


def interface_label(name):
    """Keep the Npcap ID as the selection value; show a readable adapter name."""
    try:
        iface = resolve_iface(name)
        status = 'up' if iface.is_valid() else 'unavailable'
        return f'{iface.description or iface.name} ({status}) — {name}'
    except Exception:
        return name

def capture_live(interface: str, duration: int = 10, packet_limit: int = 100):
    """Capture packets on one selected interface for a bounded time/count."""
    if not interface:
        raise ValueError("Select a network interface.")
    if duration < 1 or duration > 60:
        raise ValueError("Duration must be between 1 and 60 seconds.")
    if packet_limit < 1 or packet_limit > 2000:
        raise ValueError("Packet limit must be between 1 and 2000.")
    return sniff(iface=interface, timeout=duration, count=packet_limit, store=True, promisc=False)

def save_capture(packets, output_path: str | Path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if packets:
        wrpcap(str(output_path), packets)
    return output_path
