"""Generate a realistic multi-scenario PCAP file for CyberCage testing and demos."""
from pathlib import Path
from scapy.all import ARP, DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap


def build_demo_pcap(output_path: str | Path = "demo_incident.pcap") -> Path:
    out = Path(output_path).resolve()
    pkts = []
    base_t = 1734090000.0

    # 1. Baseline ARP + Legitimate Web & DNS Traffic (192.168.1.10)
    p_arp = Ether(src="00:11:22:33:44:10", dst="ff:ff:ff:ff:ff:ff") / ARP(
        psrc="192.168.1.1", pdst="192.168.1.10"
    )
    p_arp.time = base_t
    pkts.append(p_arp)

    p_dns_ok = (
        Ether(src="00:11:22:33:44:10", dst="00:11:22:33:44:01")
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=51001, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="portal.university.edu"))
    )
    p_dns_ok.time = base_t + 0.2
    pkts.append(p_dns_ok)

    p_http = (
        Ether(src="00:11:22:33:44:10", dst="00:11:22:33:44:01")
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51002, dport=80, flags="PA")
        / Raw(load=b"GET /home HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    p_http.time = base_t + 0.5
    pkts.append(p_http)

    # 2. Vertical TCP SYN Port Scan (192.168.1.50 -> 10.0.0.10 across 22 ports)
    for idx, port in enumerate(range(20, 42)):
        p_scan = (
            Ether(src="00:11:22:33:44:50", dst="00:11:22:33:44:01")
            / IP(src="192.168.1.50", dst="10.0.0.10")
            / TCP(sport=42000 + idx, dport=port, flags="S")
        )
        p_scan.time = base_t + 1.0 + (idx * 0.04)
        pkts.append(p_scan)

    # 3. Periodic C2 Beaconing (192.168.1.77 -> 45.33.32.156:443 every 2.0s)
    for i in range(7):
        p_beacon = (
            Ether(src="00:11:22:33:44:77", dst="00:11:22:33:44:01")
            / IP(src="192.168.1.77", dst="45.33.32.156")
            / TCP(sport=53000 + i, dport=443, flags="S")
        )
        p_beacon.time = base_t + 3.0 + (i * 2.0)
        pkts.append(p_beacon)

    # 4. Suspicious High-Entropy DNS Tunneling Query (192.168.1.77 -> 8.8.8.8)
    p_dns_exfil = (
        Ether(src="00:11:22:33:44:77", dst="00:11:22:33:44:01")
        / IP(src="192.168.1.77", dst="8.8.8.8")
        / UDP(sport=53999, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(
                qname="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.c2-tunnel.example.org"
            ),
        )
    )
    p_dns_exfil.time = base_t + 17.5
    pkts.append(p_dns_exfil)

    wrpcap(str(out), pkts)
    return out


if __name__ == "__main__":
    generated = build_demo_pcap("demo_incident.pcap")
    print(f"Generated demo capture: {generated} ({generated.stat().st_size} bytes)")
