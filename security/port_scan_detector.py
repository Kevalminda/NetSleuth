"""Compatibility API for capture-wide port-scan summaries.

The dashboard uses traffic_monitor.analyze_traffic for timed, structured alerts.
"""
from security.traffic_monitor import packet_records, initial_syn


def detect_port_scans(df, threshold: int = 6) -> list[str]:
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        raise ValueError('threshold must be a positive integer')
    groups = {}
    for record in packet_records(df):
        if initial_syn(record):
            groups.setdefault((record['source'], record['destination']), set()).add(record['port'])
    alerts = []
    for (src, dst), values in sorted(groups.items()):
        ports = [str(p) for p in sorted(values)]
        if len(ports) >= threshold:
            alerts.append(f"Possible port scan: {src} sent SYN packets to {len(ports)} distinct ports on {dst} (ports: {', '.join(ports)}).")
    return alerts
