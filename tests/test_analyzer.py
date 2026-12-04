from simulator.traffic_generator import generate_scenario
from analyzer.packet_decoder import read_pcap
from security.port_scan_detector import detect_port_scans
import pytest
from simulator.traffic_generator import SCENARIOS

def test_complete_demo_decodes_protocols_and_scan(tmp_path):
    pcap = tmp_path / "demo.pcap"
    generate_scenario("Complete demo", pcap)
    df = read_pcap(pcap)
    assert not df.empty
    assert {"TCP", "DNS", "ICMP", "UDP"}.issubset(set(df["protocol"]))
    assert detect_port_scans(df)


@pytest.mark.parametrize('scenario', list(SCENARIOS))
def test_all_scenarios_preserve_decoded_fields(scenario, tmp_path):
    path = generate_scenario(scenario, tmp_path/'scenario.pcap')
    df = read_pcap(path)
    assert not df.empty
    assert all(not warnings for warnings in df['warnings'])
    assert all(net['header_length'] == 20 for net in df['network'])
