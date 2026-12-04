import json
import pytest
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Raw, ARP, wrpcap
from scapy.layers.inet6 import IPv6ExtHdrFragment, IPv6ExtHdrHopByHop, ICMPv6EchoRequest
from scapy.utils import PcapNgWriter
from analyzer.packet_decoder import decode_packet, decode_packets, read_pcap


def decoded(packet):
    return decode_packet(packet.__class__(bytes(packet)), 1)


def test_ipv4_tcp_values_and_options():
    row = decoded(IP(src='192.0.2.1', dst='198.51.100.1', ttl=37, id=4321, flags='DF', options=b'\x01'*4) /
                  TCP(sport=1234, dport=80, seq=0xffffffff, ack=123, flags='PA', window=4096) / Raw(b'hello'))
    assert row['network']['header_length'] == 24
    assert row['network']['ttl'] == 37
    assert row['network']['identification'] == 4321
    assert row['network']['dont_fragment'] is True
    assert row['src_ip'] == '192.0.2.1'
    assert row['transport'] == dict(protocol='TCP', source_port=1234, destination_port=80,
        sequence=0xffffffff, acknowledgement=123, flags='PA', window=4096, header_length=20)
    assert row['payload_preview'] == 'hello'
    json.dumps(row)


def test_ipv6_extensions_udp():
    row = decoded(IPv6(src='2001:db8::1', dst='2001:db8::2', hlim=29) /
                  IPv6ExtHdrHopByHop() / UDP(sport=1234, dport=9999, chksum=0xabcd) / Raw(b'abc'))
    assert row['network']['hop_limit'] == 29
    assert row['network']['header_length'] == 40
    assert row['network']['fragment'] is None
    assert 'identification' not in row['network']
    assert row['transport']['length'] == 11
    assert row['transport']['checksum'] == 0xabcd
    assert row['payload_hex'] == '61 62 63'


@pytest.mark.parametrize('packet', [IP(frag=2, flags='MF') / Raw(b'abcdefgh'),
    IPv6() / IPv6ExtHdrFragment(id=123, offset=2, m=1) / Raw(b'abcdefgh')])
def test_noninitial_fragments_have_no_invented_transport(packet):
    row = decoded(packet)
    assert not row['transport']
    assert row['src_port'] == '-'
    assert row['warnings']
    if 'fragment' in row['network']:
        assert row['network']['fragment']['identification'] == 123
        assert row['network']['fragment']['offset_bytes'] == 16


@pytest.mark.parametrize('packet,protocol', [(IP()/ICMP(id=42, seq=9), 'ICMP'),
    (IPv6()/ICMPv6EchoRequest(id=42, seq=9, data=b'hello'), 'ICMPv6')])
def test_echo(packet, protocol):
    row = decoded(packet)
    assert row['protocol'] == protocol
    assert row['transport']['identifier'] == 42
    assert row['transport']['sequence'] == 9
    assert row['transport']['code'] == 0


def test_icmp_error_does_not_decode_quoted_tcp():
    row = decoded(IP()/ICMP(type=3, code=3)/IP()/TCP(sport=555, dport=80))
    assert row['protocol'] == 'ICMP'
    assert row['src_port'] == '-'
    assert 'identifier' not in row['transport']
    assert row['payload_length'] == 0


def test_dns_query_response_and_payload():
    packet = IP()/UDP(sport=53, dport=50000)/DNS(qr=1, rcode=0,
        qd=[DNSQR(qname='example.test', qtype='AAAA'), DNSQR(qname='other.test', qtype='A')],
        an=DNSRR(rrname='example.test', type='AAAA', ttl=30, rdata='2001:db8::3'))
    row = decoded(packet)
    assert row['protocol'] == 'DNS'
    assert row['info'].startswith('DNS response:')
    assert row['dns']['questions'][0]['type'] == 28
    assert row['dns']['questions'][0]['type_name'] == 'AAAA'
    assert len(row['dns']['questions']) == 2
    assert row['dns']['answers'][0]['data'] == '2001:db8::3'
    assert row['payload_length'] == len(bytes(packet[DNS]))
    assert row['payload_hex']
    json.dumps(row)


def test_dns_negative_response_without_question():
    row = decoded(IP()/UDP(sport=53)/DNS(qr=1, rcode=3, qd=[]))
    assert row['dns']['response_code'] == 3
    assert row['dns']['questions'] == []
    assert row['info'] == 'DNS response'


def test_payload_limit_padding_and_encryption():
    row = decoded(Ether()/IP()/UDP(sport=50000, dport=9999)/Raw(b'a'*300))
    assert row['payload_length'] == 300
    assert len(row['payload_preview']) == 256
    assert len(row['payload_hex'].split()) == 256
    assert row['payload_truncated']
    padded = Ether(bytes(Ether()/IP()/UDP(dport=9999)/Raw(b'abc')) + b'\x00'*20)
    assert decode_packet(padded, 1)['payload_length'] == 3
    tls = decoded(IP()/TCP(dport=443)/Raw(b'\x17\x03\x03\x00\x03abc'))
    assert tls['payload_status'] == 'likely_encrypted'
    assert tls['payload_preview'] == ''
    assert tls['payload_hex']
    assert decoded(IP()/TCP(dport=443))['payload_status'] == 'empty'
    assert decoded(IP()/TCP(dport=443)/Raw(b'plaintext'))['payload_status'] == 'available'


def test_unset_fields_not_serialized_into_fabricated_values():
    packet = IP()/UDP(dport=9999)/Raw(b'abc')
    row = decode_packet(packet, 1)
    assert row['network']['header_length'] is None
    assert row['transport']['checksum'] is None
    assert packet[UDP].len is None


@pytest.mark.parametrize('size', [0, 1, 10, 19, 20, 25, 39, 40, 43])
def test_truncated_capture_does_not_crash(size):
    wire = bytes(Ether()/IP()/TCP()/Raw(b'hello'))[:size]
    try:
        packet = Ether(wire)
    except Exception:
        packet = Raw(wire)
    row = decode_packet(packet, 1)
    assert row['packet_no'] == 1
    json.dumps(row)


def test_malformed_lengths_and_timestamp():
    row = decoded(IP(ihl=4)/TCP())
    assert row['warnings']
    assert not row['transport']
    packet = IP()/UDP(len=3)/Raw(b'hello')
    assert decode_packet(packet, 1)['payload_status'] == 'unavailable'
    packet.time = float('inf')
    assert decode_packets([packet]).iloc[0]['time'] == 'Unavailable'
    assert decode_packets([]).empty


def test_incomplete_headers_and_declared_lengths():
    packet = IP(bytes(IP()/TCP(dataofs=15)/Raw(b'abc')))
    row = decode_packet(packet, 1)
    assert row['payload_status'] == 'unavailable'
    assert any('TCP header' in warning for warning in row['warnings'])
    row = decoded(IP(len=10)/TCP())
    assert not row['transport']
    assert row['warnings']
    packet = IP(bytes(IP()/UDP(dport=9999)/Raw(b'abcdef'))[:-3])
    row = decode_packet(packet, 1)
    assert row['payload_preview'] == 'abc'
    assert any('Truncated' in warning for warning in row['warnings'])


def test_binary_payload_is_not_called_encrypted():
    row = decoded(IP()/UDP(dport=443)/Raw(b'\xff\x00\nabc'))
    assert row['payload_status'] == 'available'
    assert row['payload_hex'] == 'ff 00 0a 61 62 63'
    assert '\\x00' in row['payload_preview']


@pytest.mark.parametrize('packet,protocol', [(TCP(sport=1234, dport=80), 'TCP'),
    (UDP(dport=9999), 'UDP'), (ICMP(), 'ICMP'), (DNS(qd=DNSQR(qname='example.test')), 'DNS')])
def test_standalone_scapy_layers_remain_supported(packet, protocol):
    row = decode_packet(packet, 1)
    assert row['protocol'] == protocol
    assert row['src_ip'] == '-'
    assert not row['warnings']


def test_standalone_raw_preserves_preview():
    row = decode_packet(Raw(b'hello'), 1)
    assert row['payload_preview'] == 'hello'
    assert row['payload_length'] == 5


@pytest.mark.parametrize('extension', ['pcap', 'pcapng'])
def test_file_roundtrip(extension, tmp_path):
    path = tmp_path / f'traffic.{extension}'
    packets = [Ether()/IPv6()/UDP(dport=9999)/Raw(b'hello'), Ether()/ARP()]
    if extension == 'pcap':
        wrpcap(str(path), packets)
    else:
        with PcapNgWriter(str(path)) as writer:
            for packet in packets:
                writer.write(packet)
    df = read_pcap(path)
    assert list(df.protocol) == ['UDP', 'ARP']
    assert df.iloc[0]['transport']['length'] == 13
    assert df.iloc[0]['payload_preview'] == 'hello'
