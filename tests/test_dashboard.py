import json
import io
import pytest
from pathlib import Path
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from simulator.traffic_generator import generate_scenario
from analyzer.packet_decoder import read_pcap


def test_simulation_inspector_filters_and_clear(tmp_path):
    path = generate_scenario('Complete demo', tmp_path/'demo.pcap')
    frame = read_pcap(path)
    with patch('capture.live_capture.list_interfaces', return_value=[]), patch(
            'simulator.traffic_generator.generate_scenario', return_value=path), patch(
            'analyzer.packet_decoder.read_pcap', return_value=frame):
        app = AppTest.from_file(str(Path(__file__).parents[1]/'app.py'), default_timeout=20).run()
        assert not app.exception
        app.button[1].click().run()
        assert not app.exception
        assert app.metric[0].value == str(len(frame))
        assert any(json.loads(item.value).get('ttl') == 64 for item in app.json)
        app.multiselect[0].set_value(['DNS']).run()
        assert not app.exception
        assert len(app.dataframe[0].value) == 2
        assert any('questions' in json.loads(item.value) for item in app.json)
        app.text_input[0].set_value('[').run()
        assert not app.exception
        assert app.dataframe[0].value.empty
        next(b for b in app.button if b.label == 'Clear dashboard').click().run()
        assert not app.exception
        assert not app.metric


@pytest.mark.parametrize('valid', [True, False])
def test_upload_branch(tmp_path, valid):
    path = generate_scenario('DNS lookup', tmp_path/'input.pcap')
    upload = io.BytesIO(path.read_bytes() if valid else b'not a capture')
    upload.name = 'uploaded.pcap'
    source = (Path(__file__).parents[1]/'app.py').read_text(encoding='utf-8')
    source = source.replace('BASE_DIR = Path(__file__).parent', f'BASE_DIR = Path({str(tmp_path)!r})')
    with patch('capture.live_capture.list_interfaces', return_value=[]), patch(
            'streamlit.file_uploader', return_value=upload):
        app = AppTest.from_string(source, default_timeout=20).run()
        assert not app.exception
        if valid:
            assert app.metric[0].value == '2'
            assert any('questions' in json.loads(item.value) for item in app.json)
        else:
            assert any('Could not read capture' in error.value for error in app.error)


def test_live_controls_with_mocked_sniff(tmp_path):
    from scapy.all import Ether, IP, UDP, Raw
    source = (Path(__file__).parents[1]/'app.py').read_text(encoding='utf-8')
    source = source.replace('BASE_DIR = Path(__file__).parent', f'BASE_DIR = Path({str(tmp_path)!r})')
    with patch('capture.live_capture.list_interfaces', return_value=['test-interface']), patch(
            'capture.live_capture.default_interface', return_value='test-interface'), patch(
            'capture.live_capture.sniff', return_value=[Ether()/IP()/UDP(dport=9999)/Raw(b'hello')]) as sniff:
        app = AppTest.from_string(source, default_timeout=20).run()
        next(b for b in app.button if 'Capture live traffic' in b.label).click().run()
        assert not app.exception
        sniff.assert_called_once()
        assert app.metric[0].value == '1'
        assert any(code.value == 'hello' for code in app.code)


def test_security_alert_severities_and_evidence():
    from scapy.all import IP, TCP
    from analyzer.packet_decoder import decode_packets
    packets=[]
    for count, source, flags in [(20,'192.0.2.10','S'),(5,'192.0.2.11','S'),(1,'192.0.2.12','')]:
        for i in range(count):
            packet=IP(src=source,dst='198.51.100.1')/TCP(dport=i+1 if count==20 else 80,flags=flags)
            packet.time=1700000000+i*0.1
            packets.append(packet)
    with patch('capture.live_capture.list_interfaces', return_value=[]):
        app=AppTest.from_file(str(Path(__file__).parents[1]/'app.py'),default_timeout=20)
        app.session_state['packets_df']=decode_packets(packets)
        app.run()
        assert not app.exception
        assert any('High: port_scan' in x.value for x in app.error)
        assert any('Medium: repeated_syn' in x.value for x in app.warning)
        assert any('Informational: unusual_tcp_flags' in x.value for x in app.info)
        evidence=[json.loads(x.value) for x in app.json if '"rule"' in x.value]
        assert len(evidence)==3
        assert all(x['packet_count']==len(x['packet_numbers']) for x in evidence)
        assert all(x['timestamp'].endswith('+00:00') for x in evidence)


def test_security_missing_timestamp_explained(tmp_path):
    path=generate_scenario('Complete demo',tmp_path/'old.pcap')
    with patch('capture.live_capture.list_interfaces',return_value=[]):
        app=AppTest.from_file(str(Path(__file__).parents[1]/'app.py'),default_timeout=20)
        app.session_state['packets_df']=read_pcap(path).drop(columns=['timestamp'])
        app.run()
        assert not app.exception
        assert any('lack numeric capture timestamps' in x.value for x in app.warning)
