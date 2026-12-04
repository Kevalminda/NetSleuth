import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest
from scapy.all import Ether, IP, UDP, Raw
from dashboard.state import set_capture, clear_capture, capture_path, upload_identity
from simulator.traffic_generator import generate_scenario
from capture.live_capture import default_interface


def app_source(tmp_path):
    source=(Path(__file__).parents[1]/'app.py').read_text(encoding='utf-8')
    return source.replace('BASE_DIR = Path(__file__).parent', f'BASE_DIR = Path({str(tmp_path)!r})')


def test_atomic_state_and_unique_paths(tmp_path):
    frame=pd.DataFrame([{'packet_no':7,'timestamp':123.456}])
    state={'protocol_filter':['DNS'],'src_filter':'old','selected_packet':999,'last_upload':'remember'}
    set_capture(state,frame,'Simulation','test','file.pcap')
    assert state['packets_df'] is frame
    assert state['capture_mode']=='Simulation'
    assert not {'protocol_filter','src_filter','selected_packet'} & state.keys()
    clear_capture(state)
    assert state['packets_df'].empty and state['capture_mode']=='No capture'
    assert state['last_upload']=='remember'
    assert capture_path(tmp_path,'live')!=capture_path(tmp_path,'live')
    assert upload_identity('a',b'1')!=upload_identity('a',b'2')


def test_upload_to_simulation_to_clear_does_not_reload(tmp_path):
    fixture=generate_scenario('DNS lookup',tmp_path/'fixture.pcap')
    upload=io.BytesIO(fixture.read_bytes())
    upload.name='netsleuth_demo.pcap'
    data=tmp_path/'data'
    data.mkdir()
    benchmark=data/'netsleuth_demo.pcap'
    benchmark.write_bytes(b'preserve benchmark')
    with patch('capture.live_capture.list_interfaces',return_value=[]),patch('streamlit.file_uploader',return_value=upload):
        app=AppTest.from_string(app_source(tmp_path),default_timeout=20).run()
        assert not app.exception and app.session_state['capture_mode']=='Offline PCAP'
        app.text_input[0].set_value('no-match').run()
        app.button[1].click().run()
        assert not app.exception
        assert app.session_state['capture_mode']=='Simulation'
        assert app.metric[0].value=='19'
        assert app.text_input[0].value==''
        assert len(app.dataframe[0].value)==19
        app.run()
        assert app.session_state['capture_mode']=='Simulation'
        next(b for b in app.button if b.label=='Clear dashboard').click().run()
        app.run()
        assert not app.exception and app.session_state['packets_df'].empty
        assert app.session_state['capture_mode']=='No capture'
        next(b for b in app.button if b.label=='Reload selected PCAP').click().run()
        assert app.session_state['capture_mode']=='Offline PCAP'
    assert benchmark.read_bytes()==b'preserve benchmark'


def test_upload_cannot_replace_live_capture_on_rerun(tmp_path):
    fixture=generate_scenario('DNS lookup',tmp_path/'fixture.pcap')
    upload=io.BytesIO(fixture.read_bytes()); upload.name='upload.pcap'
    with patch('capture.live_capture.list_interfaces',return_value=['wifi']),patch(
        'capture.live_capture.default_interface',return_value='wifi'),patch('streamlit.file_uploader',return_value=upload),patch(
        'capture.live_capture.sniff',return_value=[Ether()/IP()/UDP(dport=9999)/Raw(b'captured')]):
        app=AppTest.from_string(app_source(tmp_path),default_timeout=20).run()
        next(b for b in app.button if 'Capture live traffic' in b.label).click().run()
        assert not app.exception
        assert app.session_state['capture_mode']=='Live capture'
        assert app.metric[0].value=='1'
        app.run()
        assert app.session_state['capture_mode']=='Live capture'
        assert any(c.value=='captured' for c in app.code)


@pytest.mark.parametrize('result',[[], RuntimeError('capture denied')])
def test_failed_or_empty_capture_retains_source(tmp_path,result):
    with patch('capture.live_capture.list_interfaces',return_value=['wifi']),patch(
        'capture.live_capture.default_interface',return_value='wifi'),patch('capture.live_capture.sniff') as sniff:
        if isinstance(result,Exception): sniff.side_effect=result
        else: sniff.return_value=result
        app=AppTest.from_string(app_source(tmp_path),default_timeout=20).run()
        app.button[1].click().run()
        original=app.session_state['loaded_file']
        next(b for b in app.button if 'Capture live traffic' in b.label).click().run()
        assert not app.exception
        assert app.session_state['capture_mode']=='Simulation'
        assert app.session_state['loaded_file']==original


def test_interface_prefers_active_routed_adapter():
    def iface(name):
        return SimpleNamespace(network_name=name,ips={4:['192.0.2.1' if name=='wifi' else '169.254.1.2']},is_valid=lambda:True)
    fake=SimpleNamespace(iface='ethernet',route=SimpleNamespace(route=lambda _:('wifi','192.0.2.1','192.0.2.254')))
    with patch('capture.live_capture.conf',fake),patch('capture.live_capture.list_interfaces',return_value=['ethernet','wifi']),patch('capture.live_capture.resolve_iface',side_effect=iface):
        assert default_interface()=='wifi'


def test_interface_no_devices():
    fake=SimpleNamespace(iface='missing',route=SimpleNamespace(route=lambda _:('missing','0.0.0.0','0.0.0.0')))
    with patch('capture.live_capture.conf',fake),patch('capture.live_capture.list_interfaces',return_value=[]),patch('capture.live_capture.resolve_iface',return_value=SimpleNamespace(network_name='missing')):
        assert default_interface() is None


def test_invalid_upload_keeps_previous_capture(tmp_path):
    bad=io.BytesIO(b'invalid'); bad.name='bad.pcap'
    with patch('capture.live_capture.list_interfaces',return_value=[]),patch('streamlit.file_uploader',return_value=None) as uploader:
        app=AppTest.from_string(app_source(tmp_path),default_timeout=20).run()
        app.button[1].click().run()
        old=app.session_state['loaded_file']
        uploader.return_value=bad
        app.run()
        assert not app.exception
        assert any('Could not read capture' in e.value for e in app.error)
        assert app.session_state['loaded_file']==old and app.session_state['capture_mode']=='Simulation'
