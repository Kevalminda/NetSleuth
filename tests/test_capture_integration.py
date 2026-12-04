from unittest.mock import patch
import pytest
from scapy.all import Ether, IP, TCP, Raw
from capture.live_capture import capture_live, save_capture
from analyzer.packet_decoder import read_pcap


def test_mock_capture_save_decode(tmp_path):
    packets = [Ether()/IP(ttl=37)/TCP(seq=123)/Raw(b'hello')]
    with patch('capture.live_capture.sniff', return_value=packets) as sniff:
        captured = capture_live('test-interface', 2, 10)
        sniff.assert_called_once_with(iface='test-interface', timeout=2, count=10, store=True, promisc=False)
    path = save_capture(captured, tmp_path/'capture.pcap')
    row = read_pcap(path).iloc[0]
    assert row['transport']['sequence'] == 123
    assert row['network']['ttl'] == 37


@pytest.mark.parametrize('interface,duration,count', [('', 1, 1), ('test', 0, 1), ('test', 61, 1), ('test', 1, 0), ('test', 1, 2001)])
def test_capture_validation(interface, duration, count):
    with pytest.raises(ValueError):
        capture_live(interface, duration, count)
