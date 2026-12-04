import json
import pandas as pd
import pytest
from scapy.all import IP, IPv6, TCP, UDP
from analyzer.packet_decoder import decode_packets
from security.traffic_monitor import analyze_traffic, DetectionConfig
from security.port_scan_detector import detect_port_scans


def frame(count, *, ports=None, flags='S', step=0.1, start=1700000000, ipv6=False, udp=False):
    packets = []
    for i in range(count):
        net = IPv6(src='2001:db8::1', dst='2001:db8::2') if ipv6 else IP(src='192.0.2.1', dst='192.0.2.2')
        layer = UDP(sport=40000, dport=9999) if udp else TCP(sport=40000, dport=(ports[i] if ports else 80), flags=flags)
        packet = net/layer
        packet.time = start + i*step
        packets.append(packet)
    return decode_packets(packets)


def alerts(df, rule, config=None):
    return [a for a in analyze_traffic(df, config) if a['rule'] == rule]


@pytest.mark.parametrize('ipv6', [False, True])
def test_scan_boundary_and_evidence(ipv6):
    df = frame(6, ports=list(range(20,26)), step=2, ipv6=ipv6)
    result = alerts(df, 'port_scan')
    assert len(result) == 1
    a = result[0]
    assert a['severity'] == 'Medium'
    assert a['packet_count'] == 6
    assert a['destination_ports'] == list(range(20,26))
    assert a['packet_numbers'] == list(range(1,7))
    assert a['source'] == df.iloc[0].src_ip
    assert a['destination'] == df.iloc[0].dst_ip
    assert a['first_seen'] == '2023-11-14T22:13:20.000+00:00'
    assert a['timestamp'] == '2023-11-14T22:13:30.000+00:00'
    assert a['window_seconds'] == 10 and a['threshold'] == 6
    json.dumps(a, allow_nan=False)
    assert not alerts(df.iloc[:5], 'port_scan')
    df.loc[5, 'timestamp'] += 0.01
    assert not alerts(df, 'port_scan')


def test_scan_high_and_one_alert_per_pair():
    df = frame(30, ports=list(range(30)), step=0.01)
    a = alerts(df, 'port_scan')
    assert len(a) == 1 and a[0]['severity'] == 'High'
    assert a[0]['distinct_destination_ports'] == 30


@pytest.mark.parametrize('flags', ['SA','A','R','FA','SF','SR'])
def test_replies_and_invalid_syn_combinations_not_attempts(flags):
    df = frame(20, ports=list(range(20)), flags=flags)
    assert not alerts(df, 'port_scan')
    assert not alerts(df, 'repeated_syn')
    assert not detect_port_scans(df)


@pytest.mark.parametrize('count,severity', [(4,None),(5,'Medium'),(20,'High')])
def test_repeated_syn_thresholds(count, severity):
    result = alerts(frame(count), 'repeated_syn')
    assert ([a['severity'] for a in result] == ([severity] if severity else []))
    assert not alerts(frame(count), 'port_scan')
    if result:
        assert result[0]['destination_ports'] == [80]
        assert result[0]['packet_count'] == count


def test_retries_not_combined_across_hosts_or_ports():
    df = frame(8, ports=[80]*4+[81]*4)
    assert not alerts(df, 'repeated_syn')
    df['dst_port'] = '80'
    df.loc[4:, 'dst_ip'] = '192.0.2.3'
    assert not alerts(df, 'repeated_syn')


@pytest.mark.parametrize('count,severity', [(99,None),(100,'Medium'),(500,'High')])
def test_frequency_thresholds(count, severity):
    result = alerts(frame(count, udp=True, step=0.001), 'high_frequency')
    assert [a['severity'] for a in result] == ([severity] if severity else [])
    if result:
        assert result[0]['packet_count'] == count
        assert len(result[0]['packet_numbers']) == min(100,count)
        assert result[0]['evidence_truncated'] == (count>100)


def test_rolling_windows_not_fixed_buckets_and_out_of_order():
    df = frame(100, udp=True, step=0.01, start=1700000000.5)
    normal = analyze_traffic(df)
    assert normal == analyze_traffic(df.iloc[::-1])
    assert alerts(df, 'high_frequency')
    df['timestamp'] = [1700000000+i*2 for i in range(100)]
    assert not alerts(df, 'high_frequency')


@pytest.mark.parametrize('flags', ['', 'SF', 'SR', 'FPU'])
def test_unusual_flags_info_and_medium(flags):
    assert alerts(frame(1,flags=flags),'unusual_tcp_flags')[0]['severity'] == 'Informational'
    assert alerts(frame(5,flags=flags),'unusual_tcp_flags')[0]['severity'] == 'Medium'


@pytest.mark.parametrize('flags', ['A','PA','FA','R','SA','SEC'])
def test_normal_flags_not_unusual(flags):
    assert not alerts(frame(1,flags=flags), 'unusual_tcp_flags')


def test_missing_invalid_times_and_fields_are_safe():
    assert not analyze_traffic(pd.DataFrame())
    assert not analyze_traffic(pd.DataFrame([{'src_ip': '-', 'dst_ip': '-'}]))
    df = frame(10,ports=list(range(10)))
    for value in [None,float('nan'),float('inf'),1e300,'12:00:00']:
        bad = df.copy()
        bad['timestamp'] = value
        assert not analyze_traffic(bad)
    assert not analyze_traffic(df.drop(columns=['timestamp']))
    assert detect_port_scans(df.drop(columns=['timestamp']))  # Compatibility API.
    df['dst_port'] = 'invalid'
    assert not analyze_traffic(df)
    assert not detect_port_scans(df)


def test_dns_over_tcp_still_has_transport_identity():
    df = frame(5)
    df['protocol'] = 'DNS'
    assert alerts(df,'repeated_syn')


def test_configurable_rules():
    cfg = DetectionConfig(scan_ports=3, repeated_syn_packets=3, frequency_packets=3)
    assert alerts(frame(3, ports=[1,2,3]), 'port_scan',cfg)
    assert alerts(frame(3), 'repeated_syn',cfg)
    assert alerts(frame(3,udp=True), 'high_frequency',cfg)


@pytest.mark.parametrize('kwargs', [{'scan_ports':0},{'frequency_window_seconds':float('inf')},
    {'repeated_syn_packets':2.5},{'attempt_window_seconds':-1},{'scan_ports':21}, {'frequency_packets':True}])
def test_invalid_config(kwargs):
    with pytest.raises(ValueError):
        DetectionConfig(**kwargs)


def test_timestamp_preserves_midnight_and_date():
    df=frame(6,ports=list(range(6)),start=1700006399,step=0.4)
    assert df.timestamp.iloc[-1] == 1700006401
    assert alerts(df,'port_scan')[0]['timestamp'].startswith('2023-11-15T00:00:01')


def test_frequency_and_retry_window_edges():
    cfg=DetectionConfig(frequency_packets=3)
    df=frame(3,udp=True,step=0.5)
    assert alerts(df,'high_frequency',cfg)
    df.loc[2,'timestamp']+=0.01
    assert not alerts(df,'high_frequency',cfg)
    df=frame(5,step=2.5)
    assert alerts(df,'repeated_syn')
    df.loc[4,'timestamp']+=0.01
    assert not alerts(df,'repeated_syn')


def test_distinct_ports_count_does_not_count_retries_twice():
    assert not alerts(frame(10,ports=[80,81]*5), 'port_scan')


def test_unusual_flags_outside_window_do_not_escalate():
    a=alerts(frame(5,flags='SF',step=11),'unusual_tcp_flags')[0]
    assert a['packet_count']==1 and a['severity']=='Informational'


def test_frequency_is_per_directed_endpoint_pair():
    df=frame(100,udp=True,step=0.001)
    df.loc[50:,'dst_ip']='192.0.2.3'
    assert not alerts(df,'high_frequency')


@pytest.mark.parametrize('column,value',[('src_ip',True),('dst_ip',123),('timestamp',True)])
def test_wrong_field_types_do_not_become_evidence(column,value):
    df=frame(20,ports=list(range(20)))
    df[column]=value
    assert not analyze_traffic(df)
