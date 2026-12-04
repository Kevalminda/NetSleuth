# NetSleuth – Viva notes

## 30-second explanation
NetSleuth is a network protocol analyzer. It can generate controlled packets for demonstration,
capture traffic visible to a selected local network interface, or read PCAP files. It decodes
protocols and packet fields, displays available payload data, visualizes traffic and flags a
basic possible port-scan pattern.

## Architecture
1. Capture: Scapy sniff() obtains packets from a selected interface; Windows requires Npcap.
2. Simulator: constructs repeatable TCP, DNS, ICMP, UDP and scan examples.
3. PCAP: saves captured packets for repeatable offline analysis.
4. Decoder: extracts protocol, IP addresses, ports, TCP flags, packet length and payload preview/hex.
5. Dashboard: charts, filters, packet details and CSV export.
6. Security detector: groups SYN packets by source/destination and flags many distinct destination ports.

## Viva questions
**What is packet sniffing?** Observing packets visible to a network interface or analyzing saved captures.

**What is PCAP?** A file format for storing packets for later analysis.

**TCP vs UDP?** TCP is connection-oriented and reliable/ordered; UDP is connectionless and does not guarantee delivery or order.

**What is a port?** A transport-layer identifier used to direct traffic to an application/service.

**What is a TCP three-way handshake?** SYN, SYN-ACK, ACK.

**What is DNS?** A naming system that maps domain names to IP addresses and other records.

**How does live capture work?** Scapy's sniff() reads packets from the selected interface. On Windows, Scapy uses Npcap; permissions may be required.

**Does live capture show every device's traffic?** No. It shows traffic visible to that interface. Switched networks and Wi-Fi generally limit visibility into other devices' unicast traffic.

**Can it read HTTPS passwords?** No. TLS encrypts application data. NetSleuth shows visible metadata but does not decrypt TLS.

**How does the port-scan detector work?** It flags a source/destination pair if SYN packets target at least six distinct destination ports. This is a heuristic, not proof of an attack.

**What is the difference between simulation and live capture?** Simulation constructs sample packets locally. Live capture obtains packets observed by a real network interface. The UI labels the source capture accordingly.

Only monitor networks and devices you own or are explicitly authorized to inspect.
