"""Decode PCAP packets into backward-compatible dashboard records."""
from pathlib import Path
import math
from scapy.all import rdpcap
from analyzer.packet_details import inspect_packet


def decode_packet(packet, packet_no: int) -> dict:
    row = dict(packet_no=packet_no, time=None, protocol='OTHER', src_ip='-',
               dst_ip='-', src_port='-', dst_port='-', length=0, tcp_flags='-', info='',
               payload_length=0, payload_preview='', payload_hex='',
               payload_status='unavailable', payload_note='Packet could not be decoded.',
               payload_truncated=False, network={}, transport={}, dns={}, igmp={}, warnings=[],
               timestamp=None, network_protocol='Unknown', transport_protocol='Unknown',
               application_protocol='Unknown', ip_protocol='Unknown')
    try:
        timestamp = float(packet.time)
        row['time'] = timestamp if math.isfinite(timestamp) else None
        row['timestamp'] = row['time']
    except (AttributeError, TypeError, ValueError, OverflowError):
        row['warnings'].append('Timestamp unavailable.')
    try:
        row['length'] = len(packet.original) if packet.original else len(packet)
        details = inspect_packet(packet)
        details['warnings'] = row['warnings'] + details['warnings']
        row.update(details)
        net, transport, dns = row['network'], row['transport'], row['dns']
        row['src_ip'] = str(net.get('source') or '-')
        row['dst_ip'] = str(net.get('destination') or '-')
        row['protocol'] = transport.get('protocol', net.get('protocol', 'OTHER'))
        row['network_protocol'] = {4: 'IPv4', 6: 'IPv6'}.get(net.get('version'), net.get('protocol', 'Unknown'))
        row['ip_protocol'] = transport.get('protocol', 'Unknown')
        if transport.get('protocol') in ('TCP', 'UDP'):
            row['transport_protocol'] = transport['protocol']
        if row['igmp']:
            row['protocol'] = row['ip_protocol'] = 'IGMP'
            row['info'] = row['igmp'].get('message', 'IGMP header incomplete')
        for key, name in [('src_port', 'source_port'), ('dst_port', 'destination_port')]:
            if transport.get(name) is not None:
                row[key] = str(transport[name])
        if row['protocol'] == 'TCP':
            row['tcp_flags'] = transport.get('flags') or '-'
            row['info'] = f"TCP flags: {row['tcp_flags']}"
        elif row['protocol'] in ('ICMP', 'ICMPv6'):
            row['info'] = f"{row['protocol']} type {transport.get('type')}, code {transport.get('code')}"
            echo_types = {8: 'Echo request', 0: 'Echo reply'} if row['protocol'] == 'ICMP' else {128: 'Echo request', 129: 'Echo reply'}
            if transport.get('type') in echo_types:
                row['info'] = echo_types[transport['type']]
        elif row['protocol'] == 'ARP':
            row['info'] = f"ARP operation {net.get('operation')}"
        elif row['protocol'] == 'UDP':
            row['info'] = f"UDP {row['src_port']} -> {row['dst_port']}"
        if dns:
            row['protocol'] = 'DNS'
            row['application_protocol'] = 'DNS'
            domains = ', '.join(q['domain'].rstrip('.') for q in dns['questions'] if q.get('domain'))
            kind = 'response' if dns['is_response'] else 'query'
            row['info'] = f"DNS {kind}: {domains}" if domains else f"DNS {kind}"
        if row['protocol'] == 'TCP' and row['dst_port'] == '80' and row['payload_preview'].startswith(('GET ', 'POST ', 'HEAD ')):
            row['info'] = 'HTTP request (plaintext example)'
            row['application_protocol'] = 'HTTP request signature'
    except Exception as exc:
        # One malformed Scapy packet must not prevent inspection of the capture.
        row['warnings'].append(f'Packet decoding incomplete ({type(exc).__name__}).')
    return row


def decode_packets(packets):
    import pandas as pd
    df = pd.DataFrame([decode_packet(packet, i + 1) for i, packet in enumerate(packets)])
    if not df.empty:
        df['time'] = pd.to_datetime(df['time'], unit='s', errors='coerce').dt.strftime('%H:%M:%S.%f').str[:-3].fillna('Unavailable')
    return df


def read_pcap(path: str | Path):
    return decode_packets(rdpcap(str(path)))
