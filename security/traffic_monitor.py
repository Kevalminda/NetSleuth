"""Deterministic capture-local heuristics, not attack attribution.

Each rule reports the strongest rolling window per endpoint group. Boundaries
are inclusive. Timestamps must be epoch seconds; display strings are not parsed.
SYN counts include retransmissions: they are observations, not unique sessions.
"""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import math


@dataclass(frozen=True)
class DetectionConfig:
    attempt_window_seconds: float = 10.0
    scan_ports: int = 6
    high_scan_ports: int = 20
    repeated_syn_packets: int = 5
    high_repeated_syn_packets: int = 20
    frequency_window_seconds: float = 1.0
    frequency_packets: int = 100
    high_frequency_packets: int = 500
    unusual_flags_packets: int = 1
    medium_unusual_flags_packets: int = 5

    def __post_init__(self):
        for name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f'{name} must be positive and finite')
            if not name.endswith('seconds') and not isinstance(value, int):
                raise ValueError(f'{name} must be an integer')
        for lower, upper in [('scan_ports', 'high_scan_ports'),
                             ('repeated_syn_packets', 'high_repeated_syn_packets'),
                             ('frequency_packets', 'high_frequency_packets'),
                             ('unusual_flags_packets', 'medium_unusual_flags_packets')]:
            if getattr(self, upper) < getattr(self, lower):
                raise ValueError(f'{upper} must be at least {lower}')


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        value = float(value)
        return value if math.isfinite(value) else None
    except (ValueError, TypeError, OverflowError):
        return None


def _port(value):
    value = _number(value)
    return int(value) if value is not None and value.is_integer() and 0 <= value <= 65535 else None


def _iso(value):
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='milliseconds')
    except (ValueError, OverflowError, OSError, TypeError):
        return None


def packet_records(df):
    """Ignore unusable endpoints; never infer timestamps or ports."""
    for position, row in enumerate(df.to_dict('records'), 1):
        if not isinstance(row.get('src_ip'), str) or not isinstance(row.get('dst_ip'), str):
            continue
        try:
            source = str(ipaddress.ip_address(row.get('src_ip')))
            destination = str(ipaddress.ip_address(row.get('dst_ip')))
        except (ValueError, TypeError):
            continue
        timestamp = _number(row.get('timestamp'))
        if _iso(timestamp) is None:
            timestamp = None
        transport = row.get('transport')
        transport = transport if isinstance(transport, dict) else {}
        protocol = row.get('transport_protocol')
        if protocol not in ('TCP', 'UDP'):
            protocol = transport.get('protocol', row.get('protocol'))
        flags = row.get('tcp_flags')
        flags = flags if isinstance(flags, str) else None
        # Empty flags is a legitimate NULL flags packet; '-' means unavailable.
        valid_flags = flags is not None and all(c in 'FSRPAUECN' for c in flags)
        if transport.get('flags') == '':
            flags, valid_flags = '', True
        number = _number(row.get('packet_no'))
        yield dict(source=source, destination=destination, timestamp=timestamp,
                   port=_port(row.get('dst_port')), protocol=protocol,
                   flags=flags if valid_flags else None,
                   packet_no=int(number) if number is not None and number.is_integer() else position)


def initial_syn(record):
    flags = record['flags']
    return (record['protocol'] == 'TCP' and flags is not None and 'S' in flags
            and not any(flag in flags for flag in 'ARF') and record['port'] is not None)


def _peak(records, seconds, distinct_ports=False):
    """O(n) after sorting, with O(n) retained input and bounded evidence output."""
    records = sorted(records, key=lambda r: (r['timestamp'], r['packet_no']))
    left, best, score = 0, (0, 0), (-1, -1)
    ports = Counter()
    for right, record in enumerate(records):
        ports[record['port']] += 1
        while record['timestamp'] - records[left]['timestamp'] > seconds:
            port = records[left]['port']
            ports[port] -= 1
            if not ports[port]:
                del ports[port]
            left += 1
        current = (len(ports) if distinct_ports else right-left+1, right-left+1)
        if current > score:
            score, best = current, (left, right+1)
    return records[best[0]:best[1]]


def analyze_traffic(df, config=None):
    config = config or DetectionConfig()
    groups = {}
    for record in packet_records(df):
        if record['timestamp'] is not None:
            groups.setdefault((record['source'], record['destination']), []).append(record)
    alerts = []

    def emit(rule, severity, evidence, seconds, threshold, reason):
        ports = sorted({r['port'] for r in evidence if r['port'] is not None})
        alerts.append(dict(rule=rule, severity=severity, source=evidence[0]['source'],
            destination=evidence[0]['destination'], timestamp=_iso(evidence[-1]['timestamp']),
            first_seen=_iso(evidence[0]['timestamp']), last_seen=_iso(evidence[-1]['timestamp']),
            reason=reason, packet_count=len(evidence), destination_ports=ports,
            distinct_destination_ports=len(ports), window_seconds=seconds, threshold=threshold,
            observed_span_seconds=round(evidence[-1]['timestamp']-evidence[0]['timestamp'], 6),
            packet_numbers=[r['packet_no'] for r in evidence[:100]],
            evidence_truncated=len(evidence) > 100,
            flags_counts=dict(Counter(r['flags'] for r in evidence if r['flags'] is not None))))

    for endpoints in sorted(groups):
        records = groups[endpoints]
        syns = [r for r in records if initial_syn(r)]
        if syns:
            peak = _peak(syns, config.attempt_window_seconds, True)
            count = len({r['port'] for r in peak})
            if count >= config.scan_ports:
                emit('port_scan', 'High' if count >= config.high_scan_ports else 'Medium', peak,
                     config.attempt_window_seconds, config.scan_ports,
                     'Initial TCP SYN packets reached the distinct-port threshold; possible port scan. Retransmissions are included.')
            by_port = {}
            for record in syns:
                by_port.setdefault(record['port'], []).append(record)
            for port in sorted(by_port):
                peak = _peak(by_port[port], config.attempt_window_seconds)
                if len(peak) >= config.repeated_syn_packets:
                    emit('repeated_syn', 'High' if len(peak) >= config.high_repeated_syn_packets else 'Medium',
                         peak, config.attempt_window_seconds, config.repeated_syn_packets,
                         'Repeated initial TCP SYN observations to one port; retries, loss, or repeated connections may explain this. Connection failure is not established.')
        peak = _peak(records, config.frequency_window_seconds)
        if len(peak) >= config.frequency_packets:
            emit('high_frequency', 'High' if len(peak) >= config.high_frequency_packets else 'Medium',
                 peak, config.frequency_window_seconds, config.frequency_packets,
                 'Packet count between this IP pair reached the configured frequency threshold; legitimate bursts may explain this.')
        unusual = [r for r in records if r['protocol'] == 'TCP' and r['flags'] is not None and
                   (r['flags'] == '' or ('S' in r['flags'] and ('F' in r['flags'] or 'R' in r['flags']))
                    or all(f in r['flags'] for f in 'FPU'))]
        if unusual:
            peak = _peak(unusual, config.attempt_window_seconds)
            if len(peak) >= config.unusual_flags_packets:
                emit('unusual_tcp_flags', 'Medium' if len(peak) >= config.medium_unusual_flags_packets else 'Informational',
                     peak, config.attempt_window_seconds, config.unusual_flags_packets,
                     'Observed NULL flags, SYN+FIN, SYN+RST, or FIN+PSH+URG. Malformed traffic, capture artifacts, or probing may explain this.')
    ranks = {'High': 0, 'Medium': 1, 'Informational': 2}
    return sorted(alerts, key=lambda a: (ranks[a['severity']], a['timestamp'], a['source'], a['destination'], a['rule']))
