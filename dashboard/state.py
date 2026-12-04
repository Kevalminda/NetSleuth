"""Atomic dataset transitions shared by all input modes."""
from pathlib import Path
from uuid import uuid4
import hashlib
import pandas as pd


def capture_path(data_dir, kind, suffix='.pcap'):
    directory = Path(data_dir) / 'sessions'
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f'{kind}_{uuid4().hex}{suffix}'


def upload_identity(name, content):
    return (name, hashlib.sha256(content).hexdigest())


def set_capture(state, frame, mode, source, path):
    """Call only after decoding succeeds; failed inputs leave prior data intact."""
    state['packets_df'] = frame
    state['capture_mode'] = mode
    state['capture_source'] = source
    state['loaded_file'] = str(path)
    for key in ('protocol_filter', 'src_filter', 'dst_filter', 'selected_packet'):
        if key in state:
            del state[key]


def clear_capture(state):
    # Remember the last uploaded content so an unchanged upload cannot reload.
    set_capture(state, pd.DataFrame(), 'No capture', '', '')
