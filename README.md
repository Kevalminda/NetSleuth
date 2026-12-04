# NetSleuth – Network Protocol Analyzer

Educational Python/Streamlit network protocol analyzer supporting simulated Scapy traffic,
offline PCAP/PCAPNG analysis, and optional live packet capture.

## Windows setup
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Live capture prerequisite
Install the official Npcap driver on Windows. Restart if the installer requests it.
For the first test, open VS Code/PowerShell as Administrator. Select the Wi-Fi or Ethernet
interface in NetSleuth, choose a 10-second capture, and click **Capture live traffic**.
If the interface list is empty or capture fails, check Npcap installation and permissions.
Only capture traffic on networks/devices you own or are explicitly authorized to monitor.

## Run
```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```
Open the local URL Streamlit prints, normally http://localhost:8501.

## Features
- Scapy-generated TCP handshake, HTTP example, DNS query/response, ICMP, UDP and SYN-scan pattern
- Live capture from a selected Scapy-visible interface (bounded duration and packet count)
- Offline PCAP/PCAPNG upload
- Protocol, IP, port, TCP flags, packet size and timestamp extraction
- Detailed IPv4/IPv6 headers, TCP sequence/acknowledgement/flags/window, UDP length/checksum, and ICMP/ICMPv6 echo fields
- DNS questions (domain and type), response codes, answers, authority and additional records
- Readable payload preview, hexadecimal bytes, captured payload size and availability status
- Protocol/port charts, packet filtering, CSV export and heuristic scan alert

## Important limitations
- Live capture sees only packets visible to the selected interface; switched/Wi-Fi networks do not expose all other devices' unicast traffic by default.
- HTTPS/TLS application payloads are encrypted. NetSleuth does not decrypt them.
- Payload preview is bounded to the first 256 bytes for display; the PCAP retains the captured packet.
- Port-scan detection is a simple heuristic and can produce false positives.
- Built-in scenarios are simulated and must not be described as live captures.

## Advanced inspector

The packet inspector groups fields under `network`, `transport`, and `dns`.
Existing summary columns remain available for filters, charts, scan detection and CSV export.
Missing or undecoded values are `null`; zero is retained as a real value. Constructed
Scapy packets can have unset lengths/checksums until written to a capture and decoded.
IPv6's base header is 40 bytes; extension headers are listed separately. IPv6 identification
and fragment offsets exist only when a Fragment header is present. Raw fragment offsets
are in 8-byte units; explicitly named byte offsets are also shown.

Payload means captured bytes after a recognized transport header, including decoded
DNS messages, excluding Ethernet padding. ICMP error quotes are not treated as outer
TCP/UDP traffic or application payload. UTF-8 decoding replaces invalid characters and
escapes controls; hexadecimal bytes remain available. Only the first 256 bytes are displayed.
TLS application-data record signatures are labeled **likely encrypted**, not confirmed;
ports and binary content alone do not establish encryption. Other payloads retain an unknown
encryption status. There is no TLS decryption, TCP stream reconstruction, IP fragment
reassembly, checksum validation, or comprehensive encrypted-protocol detection.
Malformed/truncated packet details produce warnings where detectable; invalid capture
files remain errors handled by the upload UI. Unsupported transport headers are marked unavailable.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Tests cover packet field values, malformed/truncated input, simulations, PCAP/PCAPNG
round trips, mocked capture/save/decode, and Streamlit inspector/filter/upload/capture controls.
Mocked capture tests do not verify Npcap, interface access, or real network capture.

## Security monitoring

The dashboard analyzes the complete current capture, independently of display filters.
Findings are heuristic indicators, not proof of attacks. No active probes or traffic
transmission are used. `security/traffic_monitor.py` exposes `analyze_traffic(df,
DetectionConfig(...))`; thresholds can be configured by callers without new dependencies.

| Rule | Default window and threshold | Severity |
| --- | --- | --- |
| Possible port scan | Initial TCP SYNs to 6 distinct ports per source/destination pair within 10 seconds | Medium; High at 20 ports |
| Repeated connection attempts | 5 initial TCP SYN observations to the same destination port per source/destination pair within 10 seconds | Medium; High at 20 SYNs |
| High packet frequency | 100 packets per directed source/destination IP pair within 1 second | Medium; High at 500 packets |
| Unusual TCP flags | NULL, SYN+FIN, SYN+RST, or FIN+PSH+URG | Informational; Medium at 5 observations within 10 seconds |

Windows roll over capture timestamps and include both endpoints. The strongest window
per rule and endpoint group is shown (repeated SYNs also group by destination port).
Each alert includes its reason, configured threshold/window, severity, endpoint addresses,
UTC first/last times, supporting count, distinct ports, observed flags, and up to 100
supporting packet numbers. A truncation marker identifies longer evidence lists.
Ties prefer the earliest window. Evidence numbers refer to the unfiltered packet monitor.

SYN-ACK replies and SYN packets with FIN/RST are excluded from attempt rules.
Retransmissions count as SYN observations; these rules do not establish unique connections,
failed handshakes, malicious intent, or a learned deviation from a site's normal traffic.
Busy legitimate services, retries, packet duplication, and offload/capture artifacts can
produce alerts. Analysis is capture-local and does not persist across captures.
Packets without usable timestamps or IP endpoints are excluded from timed rules.
Older in-memory data should be reloaded to populate the new epoch-seconds `timestamp` field.
The legacy `detect_port_scans()` string API remains capture-wide for compatibility.

Protocol records retain the existing `protocol` column and add `network_protocol`,
`ip_protocol`, `transport_protocol`, and `application_protocol`. DNS over UDP/TCP keeps
both its transport and DNS identities; ports alone do not establish applications. An
observed plaintext HTTP request is labeled as a signature. Unknown identity stays Unknown.
IGMP is identified by IPv4 protocol number 2; available membership-message header fields
are shown separately from transport/application data. Full IGMPv3 group-record decoding
and IGMP checksum validation are not implemented.
