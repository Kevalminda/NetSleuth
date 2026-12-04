from pathlib import Path
import streamlit as st
import pandas as pd
import plotly.express as px

from simulator.traffic_generator import generate_scenario, SCENARIOS
from analyzer.packet_decoder import read_pcap
from security.traffic_monitor import analyze_traffic, DetectionConfig
from capture.live_capture import list_interfaces, default_interface, interface_label, capture_live, save_capture
from dashboard.state import capture_path, upload_identity, set_capture, clear_capture

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

st.set_page_config(page_title="NetSleuth | Network Protocol Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ NetSleuth")
st.caption("Network Protocol Analyzer & Traffic Monitoring System")

if "packets_df" not in st.session_state:
    st.session_state.packets_df = pd.DataFrame()
if "loaded_file" not in st.session_state:
    st.session_state.loaded_file = ""
if "capture_mode" not in st.session_state:
    st.session_state.capture_mode = "Existing capture" if not st.session_state.packets_df.empty else "No capture"
    st.session_state.capture_source = ""

with st.sidebar:
    st.header("Traffic controls")
    st.subheader("Simulation")
    scenario = st.selectbox("Choose simulation", list(SCENARIOS.keys()))
    if st.button("▶ Generate selected scenario", width="stretch"):
        try:
            target = capture_path(DATA_DIR, 'simulation')
            generate_scenario(scenario, target)
            set_capture(st.session_state, read_pcap(target), 'Simulation', scenario, target)
            st.success("Scenario generated and decoded.")
        except Exception as exc:
            st.error(f"Simulation failed; previous dataset retained: {exc}")
    if st.button("⚡ Generate complete demo", width="stretch"):
        try:
            target = capture_path(DATA_DIR, 'simulation')
            generate_scenario("Complete demo", target)
            set_capture(st.session_state, read_pcap(target), 'Simulation', 'Complete demo', target)
            st.success("Complete demo generated.")
        except Exception as exc:
            st.error(f"Simulation failed; previous dataset retained: {exc}")

    st.divider()
    st.subheader("Live packet capture")
    st.caption("Captures traffic visible to your selected network interface. Use only on networks you are authorized to monitor.")
    try:
        interfaces = list_interfaces()
        preferred = default_interface()
        if interfaces:
            default_index = interfaces.index(preferred) if preferred in interfaces else 0
            selected_interface = st.selectbox("Network interface", interfaces, index=default_index, format_func=interface_label, key="capture_interface")
            capture_seconds = st.slider("Capture duration (seconds)", 1, 30, 10)
            packet_limit = st.number_input("Maximum packets", min_value=1, max_value=1000, value=100, step=25)
            if st.button("⏺ Capture live traffic", width="stretch"):
                with st.spinner(f"Capturing on selected interface for up to {capture_seconds} seconds..."):
                    try:
                        captured = capture_live(selected_interface, int(capture_seconds), int(packet_limit))
                        if captured:
                            target = capture_path(DATA_DIR, 'live')
                            save_capture(captured, target)
                            set_capture(st.session_state, read_pcap(target), 'Live capture', interface_label(selected_interface), target)
                            st.success(f"Captured {len(captured)} packets.")
                        else:
                            st.warning("No packets observed. Previous dataset retained. Check the selected interface and try again.")
                    except Exception as exc:
                        st.error(f"Live capture failed; previous dataset retained: {exc}")
                        st.info("On Windows, install Npcap and run the terminal/VS Code as Administrator if required.")
        else:
            st.warning("Scapy did not find any capture interfaces.")
    except Exception as exc:
        st.warning(f"Could not list interfaces: {exc}")

    st.divider()
    st.subheader("Load a PCAP file")
    uploaded = st.file_uploader("Choose .pcap or .pcapng", type=["pcap", "pcapng"])
    if uploaded is not None:
        content = uploaded.getvalue()
        identity = upload_identity(uploaded.name, content)
        reload_upload = st.button("Reload selected PCAP", key="reload_pcap", width="stretch")
        if identity != st.session_state.get('last_upload') or reload_upload:
            st.session_state.last_upload = identity
            try:
                target = capture_path(DATA_DIR, 'upload', Path(uploaded.name).suffix.lower())
                target.write_bytes(content)
                set_capture(st.session_state, read_pcap(target), 'Offline PCAP', Path(uploaded.name).name, target)
                st.success(f"Loaded {uploaded.name}")
            except Exception as exc:
                st.error(f"Could not read capture; previous dataset retained: {exc}")
    if st.button("Clear dashboard", width="stretch"):
        clear_capture(st.session_state)

df = st.session_state.packets_df.copy()
with st.container(border=True):
    st.markdown(f"**Mode: {st.session_state.capture_mode}**")
    if st.session_state.capture_source:
        st.text(st.session_state.capture_source)
    st.caption("The mode describes the displayed dataset. Live capture is a bounded snapshot, not a continuous feed.")
if df.empty:
    st.subheader("Welcome to your network analysis lab")
    st.write("Choose a simulation, capture live traffic, or load an existing PCAP file.")
    st.markdown("**Recommended demo:** Generate complete demo → inspect payload → then capture your own authorized traffic.")
    st.stop()

total = len(df)
c1, c2, c3, c4 = st.columns(4, border=True)
c1.metric("Total packets", f"{total:,}")
c2.metric("Protocols observed", int(df["protocol"].nunique()))
c3.metric("Unique source IPs", int(df["src_ip"].nunique()))
c4.metric("Total traffic", f"{int(df['length'].sum()):,} B")
times = pd.to_datetime(df.get('timestamp', pd.Series(dtype=float)), unit='s', errors='coerce', utc=True).dropna()
if not times.empty:
    span = (times.max() - times.min()).total_seconds()
    rate = f"{len(times) / span:,.1f} packets/s" if span > 0 else "rate unavailable (zero observed span)"
    st.caption(f"Observed span: {span:,.3f}s · {rate} · {times.min().isoformat(timespec='milliseconds')} to {times.max().isoformat(timespec='milliseconds')} · UTC")
overview_tab, packets_tab, security_tab = st.tabs(["Overview", "Packets", "Security"])

with overview_tab:
    left, right = st.columns(2)
    with left:
        st.subheader("Protocol distribution")
        proto_df = df["protocol"].value_counts().rename_axis("Protocol").reset_index(name="Packets")
        fig = px.pie(proto_df, names="Protocol", values="Packets", hole=0.55,
                     color_discrete_sequence=px.colors.qualitative.Safe)
        fig.update_layout(height=300, margin=dict(t=15, b=35, l=5, r=5), legend=dict(orientation='h', y=-0.15))
        fig.update_traces(textinfo='label+percent', hovertemplate='%{label}: %{value} packets<extra></extra>')
        st.plotly_chart(fig, width="stretch", alt="Packet share by decoded protocol")
    with right:
        st.subheader("Traffic by destination port")
        port_df = df[df["dst_port"] != "-"].copy()
        if not port_df.empty:
            counts = port_df["dst_port"].astype(str).value_counts().head(10).rename_axis("Port").reset_index(name="Packets")
            fig2 = px.bar(counts, x="Port", y="Packets", color="Packets", color_continuous_scale="Blues")
            fig2.update_layout(height=300, margin=dict(t=15, b=35, l=5, r=5), coloraxis_showscale=False)
            fig2.update_xaxes(type='category')
            fig2.update_yaxes(dtick=1)
            st.plotly_chart(fig2, width="stretch", alt="Packet counts for the ten busiest destination ports")
        else:
            st.write("No transport ports in this capture.")

with packets_tab:
    st.divider()
    st.subheader("Packet monitor")
    f1, f2, f3 = st.columns(3)
    protocol_filter = f1.multiselect("Protocol", sorted(df["protocol"].unique()), default=sorted(df["protocol"].unique()), key="protocol_filter")
    src_filter = f2.text_input("Source IP contains", key="src_filter")
    dst_filter = f3.text_input("Destination IP contains", key="dst_filter")
    filtered = df[df["protocol"].isin(protocol_filter)]
    if src_filter:
        filtered = filtered[filtered["src_ip"].str.contains(src_filter, case=False, na=False, regex=False)]
    if dst_filter:
        filtered = filtered[filtered["dst_ip"].str.contains(dst_filter, case=False, na=False, regex=False)]
    display_cols = ["packet_no", "time", "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "length", "tcp_flags", "info"]
    st.caption(f"Showing {len(filtered):,} of {len(df):,} packets. Packet numbers remain unchanged by filters.")
    st.dataframe(filtered[display_cols], width="stretch", hide_index=True, height=300, alt="Filtered captured packets with original packet numbers")
    st.download_button("⬇ Download filtered packets (CSV)", filtered.to_csv(index=False).encode("utf-8"),
                       file_name="netsleuth_packets.csv", mime="text/csv")
    
    st.divider()
    st.subheader("Packet inspector")
    if not filtered.empty:
        selected = st.selectbox("Select packet number", filtered["packet_no"].tolist(), format_func=lambda n: f"Packet #{n}", key="selected_packet")
        row = filtered[filtered["packet_no"] == selected].iloc[0]
        detail_cols = ["time", "protocol", "network_protocol", "ip_protocol", "transport_protocol", "application_protocol", "src_ip", "src_port", "dst_ip", "dst_port", "length", "tcp_flags", "info", "payload_length"]
        st.text(f"{row['src_ip']}:{row['src_port']} → {row['dst_ip']}:{row['dst_port']}")
        st.caption(f"{row['protocol']} · {row['length']} captured bytes · original packet #{row['packet_no']} · {row['time']} UTC")
        with st.expander("Packet summary and protocol identities"):
            st.json({k: str(row[k]) for k in detail_cols if k in row.index})
        st.caption("Header lengths and fragment byte offsets are in bytes. null means absent or unavailable. IPv6 identification exists only in a Fragment header.")
        for label, key in [("Network header", "network"), ("Transport / control header", "transport"), ("DNS message", "dns"), ("IGMP control message", "igmp")]:
            details = row.get(key, {})
            if details:
                with st.expander(label, expanded=True):
                    st.json(details, expanded=1)
        for warning in row.get("warnings", []):
            st.warning(warning)
        st.caption(f"Payload status: {row.get('payload_status', 'unavailable')}. {row.get('payload_note', '')}")
        if row.get("payload_truncated", False):
            st.caption(f"Showing the first 256 of {row['payload_length']} captured payload bytes.")
        st.markdown("**Readable payload preview**")
        payload = str(row.get("payload_preview", ""))
        if payload:
            st.code(payload, language="text")
        else:
            st.caption("Readable text unavailable or suppressed for likely encrypted payload. See payload status and decoded protocol fields above.")
        st.markdown("**Payload bytes (hexadecimal, first 256 bytes)**")
        payload_hex = str(row.get("payload_hex", ""))
        if payload_hex:
            st.code(payload_hex, language="text")
        else:
            st.caption("No raw payload bytes available for this packet.")
    else:
        st.warning("No packets match the current filters.")

with security_tab:
    st.divider()
    st.subheader("Security monitor – heuristic traffic indicators")
    st.caption("Capture-wide heuristic review, independent of packet filters. Alerts do not establish an attack. SYN observations include retransmissions; successful or failed sessions are not inferred.")
    config = DetectionConfig()
    st.caption(f"Thresholds: {config.scan_ports} distinct ports or {config.repeated_syn_packets} initial SYNs to one port in {config.attempt_window_seconds:g}s; {config.frequency_packets} packets per IP pair in {config.frequency_window_seconds:g}s. Unusual TCP flags are also reported. Alert times are UTC.")
    missing_times = int(pd.to_numeric(df.get('timestamp', pd.Series(index=df.index, dtype=float)), errors='coerce').isna().sum())
    if missing_times:
        st.warning(f"{missing_times} packets lack numeric capture timestamps and are excluded from timed detection. Reload older captures to enable detection.")
    alerts = analyze_traffic(df, config)
    severity_columns = st.columns(3, border=True)
    for column, severity in zip(severity_columns, ('High', 'Medium', 'Informational')):
        column.metric(f'{severity} indicators', sum(a['severity'] == severity for a in alerts))
    if alerts:
        for alert in alerts:
            message = f"{alert['severity']}: {alert['rule']} | {alert['packet_count']} supporting packets"
            if alert['severity'] == 'High':
                st.error(message)
            elif alert['severity'] == 'Medium':
                st.warning(message)
            else:
                st.info(message)
            st.text(f"Source IP: {alert['source']}\nDestination IP: {alert['destination']}")
            st.caption(f"UTC evidence window: {alert['first_seen']} → {alert['last_seen']}")
            st.text(alert['reason'])
            with st.expander("Detection evidence"):
                st.caption(f"{alert['distinct_destination_ports']} destination ports · configured window {alert['window_seconds']:g}s · threshold {alert['threshold']}")
                evidence = df[df['packet_no'].isin(alert['packet_numbers'])]
                st.dataframe(evidence[display_cols], hide_index=True, height=200, width="stretch", alt="Original captured packets supporting this heuristic indicator")
                if alert['evidence_truncated']:
                    st.caption("The first 100 evidence packet numbers are shown; the supporting count includes the full detected window.")
                st.json(alert)
    else:
        st.info("No configured heuristic thresholds met among packets eligible for timed analysis. This does not establish that the traffic is safe.")
    st.caption(f"Input: {Path(st.session_state.loaded_file).name if st.session_state.loaded_file else 'No file'} | Alerts are heuristic indicators, not proof of malicious activity. HTTPS/TLS payloads remain encrypted unless separately decrypted with authorized session keys.")
