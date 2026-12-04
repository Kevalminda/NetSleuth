"""Create reproducible educational traffic using Scapy."""
from pathlib import Path
import time
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, ICMP, Raw, wrpcap

CLIENT, SERVER, DNS_SERVER = "192.0.2.10", "198.51.100.20", "192.0.2.53"
MAC_CLIENT, MAC_SERVER = "02:00:00:00:00:10", "02:00:00:00:00:20"

SCENARIOS = {
    "TCP web connection": "TCP handshake plus an illustrative plaintext HTTP request.",
    "DNS lookup": "DNS query and response.",
    "ICMP ping": "ICMP echo request and reply.",
    "UDP traffic": "A UDP datagram.",
    "Port scan pattern": "SYN attempts to multiple destination ports.",
    "Complete demo": "Combined TCP, HTTP, DNS, ICMP, UDP and port-scan scenarios."
}

def frame(payload):
    return Ether(src=MAC_CLIENT, dst=MAC_SERVER) / payload

def tcp_handshake():
    return [
        frame(IP(src=CLIENT, dst=SERVER) / TCP(sport=51520, dport=443, flags="S", seq=1000)),
        Ether(src=MAC_SERVER, dst=MAC_CLIENT) / IP(src=SERVER, dst=CLIENT) / TCP(sport=443, dport=51520, flags="SA", seq=5000, ack=1001),
        frame(IP(src=CLIENT, dst=SERVER) / TCP(sport=51520, dport=443, flags="A", seq=1001, ack=5001))
    ]

def http_example():
    request = b"GET /demo HTTP/1.1\r\nHost: example.test\r\nUser-Agent: NetSleuth-Demo\r\n\r\n"
    return [frame(IP(src=CLIENT, dst=SERVER) / TCP(sport=51521, dport=80, flags="PA", seq=2000, ack=1) / Raw(load=request))]

def dns_traffic():
    query = frame(IP(src=CLIENT, dst=DNS_SERVER) / UDP(sport=53000, dport=53) / DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.test")))
    response = Ether(src=MAC_SERVER, dst=MAC_CLIENT) / IP(src=DNS_SERVER, dst=CLIENT) / UDP(sport=53, dport=53000) / DNS(
        id=0x1234, qr=1, aa=1, rd=1, ra=1, qd=DNSQR(qname="example.test"),
        an=DNSRR(rrname="example.test", type="A", ttl=60, rdata="203.0.113.8"))
    return [query, response]

def icmp_traffic():
    return [
        frame(IP(src=CLIENT, dst=SERVER) / ICMP(type="echo-request", id=7, seq=1)),
        Ether(src=MAC_SERVER, dst=MAC_CLIENT) / IP(src=SERVER, dst=CLIENT) / ICMP(type="echo-reply", id=7, seq=1)
    ]

def udp_traffic():
    return [frame(IP(src=CLIENT, dst=SERVER) / UDP(sport=54000, dport=9999) / Raw(load=b"NetSleuth simulated UDP payload"))]

def port_scan():
    return [frame(IP(src="192.0.2.50", dst=SERVER) / TCP(sport=40000+i, dport=port, flags="S", seq=3000+i))
            for i, port in enumerate([21, 22, 23, 25, 80, 443, 445, 3306, 5432, 8080])]

def generate_scenario(name: str, output_path: str | Path) -> Path:
    if name == "TCP web connection":
        packets = tcp_handshake() + http_example()
    elif name == "DNS lookup":
        packets = dns_traffic()
    elif name == "ICMP ping":
        packets = icmp_traffic()
    elif name == "UDP traffic":
        packets = udp_traffic()
    elif name == "Port scan pattern":
        packets = port_scan()
    elif name == "Complete demo":
        packets = tcp_handshake() + http_example() + dns_traffic() + icmp_traffic() + udp_traffic() + port_scan()
    else:
        raise ValueError(f"Unknown scenario: {name}")
    base = time.time()
    for i, packet in enumerate(packets):
        packet.time = base + i * 0.15
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), packets)
    return output_path
