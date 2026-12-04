import pytest
from scapy.all import IP, IPv6, UDP, TCP, DNS, DNSQR, Raw, Ether, wrpcap
from analyzer.packet_decoder import decode_packet, read_pcap


@pytest.mark.parametrize('kind,message', [(0x11,'Membership query'),(0x12,'IGMPv1 membership report'),
    (0x16,'IGMPv2 membership report'),(0x17,'Leave group'),(0x22,'IGMPv3 membership report')])
def test_igmp_identification_without_contrib(kind,message):
    raw = bytes([kind,0,0x12,0x34,224,0,0,1]) if kind!=0x22 else bytes.fromhex('22 00 12 34 00 00 00 00')
    row = decode_packet(IP(bytes(IP(proto=2)/Raw(raw))),1)
    assert row['protocol'] == row['ip_protocol'] == 'IGMP'
    assert row['network_protocol'] == 'IPv4'
    assert row['transport_protocol'] == row['application_protocol'] == 'Unknown'
    assert row['igmp']['message'] == message
    assert row['igmp']['checksum'] == 0x1234
    assert not row['warnings']
    assert not row['transport']


def test_igmp_v3_scapy_and_pcap(tmp_path):
    try:
        from scapy.layers.igmp import IGMPv3_MQ, IGMPv3_MR
        query = IGMPv3_MQ(gaddr='224.0.0.1', srcaddrs=['192.0.2.1','192.0.2.2'])
        report = IGMPv3_MR()
    except ImportError:  # Scapy 2.6 compatibility.
        from scapy.contrib.igmpv3 import IGMPv3, IGMPv3mq, IGMPv3mr
        query = IGMPv3(type=0x11)/IGMPv3mq(gaddr='224.0.0.1', srcaddrs=['192.0.2.1','192.0.2.2'])
        report = IGMPv3(type=0x22)/IGMPv3mr()
    packets = [Ether()/IP(proto=2)/query, Ether()/IP(proto=2)/report]
    path = tmp_path/'igmp.pcap'
    wrpcap(str(path),packets)
    df = read_pcap(path)
    assert df.protocol.tolist() == ['IGMP','IGMP']
    assert df.iloc[0].igmp['source_count'] == 2
    assert df.iloc[0].igmp['group_address'] == '224.0.0.1'
    assert df.iloc[1].igmp['group_record_count'] == 0


def test_truncated_igmp_does_not_invent_fields():
    row=decode_packet(IP(bytes(IP(proto=2)/Raw(b'\x11'))),1)
    assert row['protocol']=='IGMP'
    assert row['igmp']['type']==17 and row['igmp']['checksum'] is None
    assert row['warnings']


def test_noninitial_fragment_not_read_as_igmp_header():
    row=decode_packet(IP(bytes(IP(proto=2,frag=1)/Raw(b'12345678'))),1)
    assert not row['igmp']
    assert row['warnings']


@pytest.mark.parametrize('net',[IP(),IPv6()])
@pytest.mark.parametrize('transport',[UDP(sport=1234,dport=53),TCP(sport=1234,dport=53)])
def test_dns_identity_separates_layers(net,transport):
    packet=net/transport/DNS(qd=DNSQR(qname='example.test'))
    row=decode_packet(packet,1)
    assert row['protocol']=='DNS'
    assert row['application_protocol']=='DNS'
    assert row['transport_protocol']==transport.name
    assert row['network_protocol']==('IPv4' if isinstance(net,IP) else 'IPv6')


def test_port_alone_does_not_identify_application():
    row=decode_packet(IP()/TCP(dport=443)/Raw(b'unknown'),1)
    assert row['application_protocol']=='Unknown'


@pytest.mark.parametrize('raw',[bytes.fromhex('11 00 00 00 00 00 00 00 00'),bytes.fromhex('22 00 00 00 00 00 00 01'),bytes.fromhex('22 00 00 00 00 00 00 01 01 00 00 01 e0 00 00 01')])
def test_incomplete_igmp_extended_bodies(raw):
    row=decode_packet(IP(bytes(IP(proto=2)/Raw(raw))),1)
    assert row['protocol']=='IGMP'
    assert row['warnings']
