"""Conservative, outer-layer inspection of Scapy packets.

None means absent/not decoded, never a guessed wire value. No reassembly or
decryption is performed. Constructed Scapy packets retain unset lengths/checksums.
"""
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Raw
from scapy.layers.inet6 import IPv6ExtHdrFragment
from scapy.packet import NoPayload, Padding
from socket import inet_ntoa


def field(layer, name):
    if layer is None or name not in layer.fieldtype:
        return None
    # Dissection can leave defaults behind when a header is incomplete.
    if layer.original and name not in layer.fields:
        return None
    return layer.getfieldval(name)


def text(value):
    return value.decode('utf-8', errors='replace') if isinstance(value, bytes) else str(value)


def fields(layer, mapping):
    return {label: field(layer, name) for label, name in mapping.items()}


def dns_details(dns):
    result = fields(dns, {'id': 'id', 'is_response': 'qr', 'response_code': 'rcode',
                          'authoritative': 'aa', 'truncated': 'tc',
                          'recursion_available': 'ra'})
    for section, name in [('questions', 'qd'), ('answers', 'an'),
                          ('authority', 'ns'), ('additional', 'ar')]:
        records = field(dns, name)
        result[section] = []
        if records is None:
            continue
        # Scapy 2.6+ exposes list fields; older packet chains remain supported.
        if not isinstance(records, list):
            chain = []
            while records and not isinstance(records, NoPayload):
                chain.append(records)
                records = records.payload
            records = chain
        for record in records:
            if section == 'questions':
                entry = fields(record, {'domain': 'qname', 'type': 'qtype', 'class': 'qclass'})
                type_field = 'qtype'
            else:
                entry = fields(record, {'name': 'rrname', 'type': 'type', 'class': 'rclass',
                                        'ttl': 'ttl', 'data': 'rdata'})
                type_field = 'type'
                # MX/SOA/SRV and other structured resource records.
                entry['fields'] = {k: text(v) for k, v in record.fields.items()}
            for key in ('domain', 'name', 'data'):
                if entry.get(key) is not None:
                    entry[key] = text(entry[key])
            if entry['type'] is not None:
                entry['type_name'] = record.fieldtype[type_field].i2repr(record, entry['type'])
            result[section].append(entry)
    return result


def inspect_packet(packet, limit=256):
    result = {'network': {}, 'transport': {}, 'dns': {}, 'warnings': [],
              'payload_status': 'unavailable', 'payload_note': 'No decoded payload available.',
              'payload_length': 0, 'payload_preview': '', 'payload_hex': '',
              'payload_truncated': False, 'igmp': {}}
    layer = packet
    while layer and not isinstance(layer, (IP, IPv6, ARP, TCP, UDP, ICMP, DNS, Raw, NoPayload)):
        if layer.__class__.__name__.startswith('ICMPv6'):
            break
        layer = layer.payload
    if not layer or isinstance(layer, NoPayload):
        return result
    network = layer
    if isinstance(layer, Raw):
        result.update(payload_fields(bytes(layer.load), limit))
        result['payload_note'] = 'Undissected Raw bytes; protocol and encryption status unknown.'
        return result
    if isinstance(layer, DNS):
        result['dns'] = dns_details(layer)
        result.update(payload_fields(bytes(layer), limit))
        return result
    fragmented = False
    if isinstance(layer, IP):
        result['network'] = fields(layer, {'version': 'version', 'source': 'src',
            'destination': 'dst', 'ttl': 'ttl', 'identification': 'id',
            'total_length': 'len', 'fragment_offset': 'frag', 'protocol_number': 'proto'})
        ihl, flags = field(layer, 'ihl'), field(layer, 'flags')
        result['network'].update(header_length=ihl * 4 if ihl is not None else None,
            flags=str(flags) if flags is not None else None,
            more_fragments=bool(int(flags) & 1) if flags is not None else None,
            dont_fragment=bool(int(flags) & 2) if flags is not None else None,
            fragment_offset_bytes=field(layer, 'frag') * 8 if field(layer, 'frag') is not None else None)
        if ihl is not None and ihl < 5:
            result['warnings'].append('Invalid IPv4 header length; transport not decoded.')
            return result
        if ihl is not None and ((layer.original and len(layer.original) < ihl * 4)
                or (field(layer, 'len') is not None and field(layer, 'len') < ihl * 4)):
            result['warnings'].append('Incomplete or inconsistent IPv4 header; transport unavailable.')
            return result
        fragmented = bool(field(layer, 'frag') or (flags is not None and int(flags) & 1))
        if field(layer, 'frag'):
            result['warnings'].append('Non-initial IPv4 fragment; transport unavailable without reassembly.')
            return result
        layer = layer.payload
    elif isinstance(layer, IPv6):
        result['network'] = fields(layer, {'version': 'version', 'source': 'src',
            'destination': 'dst', 'hop_limit': 'hlim', 'payload_length': 'plen'})
        result['network']['header_length'] = 40
        result['network']['fragment'] = None
        layer = layer.payload
        extensions = []
        while layer and layer.__class__.__name__.startswith('IPv6ExtHdr'):
            extensions.append(layer.name)
            if isinstance(layer, IPv6ExtHdrFragment):
                result['network']['fragment'] = fields(layer, {'identification': 'id',
                    'offset': 'offset', 'more_fragments': 'm'})
                offset = field(layer, 'offset')
                result['network']['fragment']['offset_bytes'] = offset * 8 if offset is not None else None
                fragmented = bool(offset or field(layer, 'm'))
                if offset:
                    result['warnings'].append('Non-initial IPv6 fragment; transport unavailable without reassembly.')
                    return result
            layer = layer.payload
        result['network']['extensions'] = extensions
    elif isinstance(layer, ARP):
        result['network'] = fields(layer, {'source': 'psrc', 'destination': 'pdst', 'operation': 'op'})
        result['network']['protocol'] = 'ARP'
        return result
    if isinstance(network, (IP, IPv6)) and network.original:
        declared = field(network, 'len') if isinstance(network, IP) else field(network, 'plen')
        expected = declared if isinstance(network, IP) else (40 + declared if declared else None)
        if expected and expected > len(network.original):
            result['warnings'].append('Truncated network packet: declared length exceeds captured bytes.')
    if fragmented:
        result['warnings'].append('Fragmented packet: payload is incomplete; no reassembly performed.')
    if isinstance(network, IP) and field(network, 'proto') == 2:
        # IGMP is an IPv4 control protocol, not a transport or application.
        # Header protocol 2 is sufficient to identify it even if Scapy left Raw.
        result['igmp'] = {'protocol': 'IGMP', 'type': None, 'checksum': None}
        raw = layer.original if layer.original else bytes(layer)
        declared = field(network, 'len')
        ihl = field(network, 'ihl')
        if declared is not None and ihl is not None:
            raw = raw[:max(0, declared - ihl * 4)]
        if raw:
            result['igmp']['type'] = raw[0]
        if len(raw) < 8:
            result['warnings'].append('Truncated IGMP header; some control fields unavailable.')
        else:
            kind = raw[0]
            result['igmp']['checksum'] = int.from_bytes(raw[2:4], 'big')
            result['igmp']['message'] = {0x11: 'Membership query', 0x12: 'IGMPv1 membership report',
                0x16: 'IGMPv2 membership report', 0x17: 'Leave group',
                0x22: 'IGMPv3 membership report'}.get(kind, 'Unknown IGMP message type')
            if kind in (0x11, 0x12, 0x16, 0x17):
                result['igmp']['group_address'] = inet_ntoa(raw[4:8])
            if kind == 0x11:
                result['igmp']['max_response_code'] = raw[1]
                if 8 < len(raw) < 12:
                    result['warnings'].append('Incomplete extended IGMP query header.')
                if len(raw) >= 12:
                    result['igmp']['source_count'] = int.from_bytes(raw[10:12], 'big')
                    if len(raw) < 12 + 4 * result['igmp']['source_count']:
                        result['warnings'].append('Truncated IGMPv3 query source list.')
            if kind == 0x22:
                result['igmp']['group_record_count'] = int.from_bytes(raw[6:8], 'big')
                offset = 8
                for _ in range(result['igmp']['group_record_count']):
                    if len(raw) < offset + 8:
                        result['warnings'].append('Truncated IGMPv3 group records.')
                        break
                    size = 8 + 4 * raw[offset + 1] + 4 * int.from_bytes(raw[offset+2:offset+4], 'big')
                    if len(raw) < offset + size:
                        result['warnings'].append('Truncated IGMPv3 group record sources or auxiliary data.')
                        break
                    offset += size
        result['payload_note'] = 'IGMP membership control message; not application payload.'
        return result
    if isinstance(layer, TCP):
        transport = fields(layer, {'source_port': 'sport', 'destination_port': 'dport',
            'sequence': 'seq', 'acknowledgement': 'ack', 'window': 'window'})
        flags, offset = field(layer, 'flags'), field(layer, 'dataofs')
        transport.update(protocol='TCP', flags=str(flags) if flags is not None else None,
                         header_length=offset * 4 if offset is not None else None)
        result['transport'] = transport
        if offset is not None and offset < 5:
            result['warnings'].append('Invalid TCP header length; payload unavailable.')
            return result
        if offset is not None and layer.original and len(layer.original) < offset * 4:
            result['warnings'].append('Truncated TCP header; payload unavailable.')
            return result
    elif isinstance(layer, UDP):
        result['transport'] = fields(layer, {'source_port': 'sport', 'destination_port': 'dport',
                                            'length': 'len', 'checksum': 'chksum'})
        result['transport']['protocol'] = 'UDP'
        if field(layer, 'len') is not None and field(layer, 'len') < 8:
            result['warnings'].append('Invalid UDP length; payload unavailable.')
            return result
    elif isinstance(layer, ICMP) or layer.__class__.__name__.startswith('ICMPv6'):
        result['transport'] = fields(layer, {'type': 'type', 'code': 'code'})
        result['transport']['protocol'] = 'ICMP' if isinstance(layer, ICMP) else 'ICMPv6'
        echo_types = (0, 8) if isinstance(layer, ICMP) else (128, 129)
        if field(layer, 'type') in echo_types:
            result['transport'].update(fields(layer, {'identifier': 'id', 'sequence': 'seq'}))
        else:
            result['payload_note'] = 'ICMP control/error body; quoted packets are not application payload.'
            return result
    else:
        result['warnings'].append('Transport header unavailable or unsupported.')
        return result
    payload = layer.payload
    if isinstance(payload, DNS) and not fragmented:
        try:
            result['dns'] = dns_details(payload)
        except (AttributeError, IndexError, TypeError, ValueError):
            result['warnings'].append('DNS message incomplete or malformed.')
    # Remove Ethernet padding, including padding attached beneath DNS/Raw.
    copy = payload.copy()
    padding = copy.getlayer(Padding)
    if padding is copy:
        raw = b''
    else:
        if padding is not None and padding.underlayer is not None:
            padding.underlayer.remove_payload()
        raw = bytes(copy)
    if isinstance(layer, UDP) and field(layer, 'len') is not None:
        size = field(layer, 'len') - 8
        if size > len(raw) and not fragmented:
            result['warnings'].append('UDP payload shorter than declared length.')
        raw = raw[:size]
    # ICMPv6 echo data is a field, not a Raw layer.
    if layer.__class__.__name__ in ('ICMPv6EchoRequest', 'ICMPv6EchoReply'):
        raw = field(layer, 'data') or b''
    result.update(payload_fields(raw, limit, isinstance(layer, TCP)))
    return result


def payload_fields(raw, limit=256, tcp=False):
    result = dict(payload_length=len(raw), payload_hex=raw[:limit].hex(' '),
                  payload_truncated=len(raw) > limit, payload_preview='')
    if not raw:
        result.update(payload_status='empty', payload_note='No application payload bytes captured.')
        return result
    result.update(payload_status='available', payload_note='Captured payload; encryption status unknown.')
    # A port number or high entropy alone is not evidence of encryption.
    if (tcp and len(raw) >= 5 and raw[0] == 23
            and raw[1] == 3 and raw[2] <= 4 and 0 < int.from_bytes(raw[3:5], 'big') <= 18432):
        result.update(payload_status='likely_encrypted',
                      payload_note='TLS application-data record signature; likely encrypted. No decryption performed.')
    else:
        preview = raw[:limit].decode('utf-8', errors='replace')
        result['payload_preview'] = ''.join(c if c.isprintable() else
            {'\n': '\\n', '\r': '\\r', '\t': '\\t'}.get(c, f'\\x{ord(c):02x}') for c in preview)
    return result
