import csv
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from scapy.all import ARP, DNS, DNSQR, IP, IPv6, ICMP, PcapReader, TCP, UDP, Ether

from utils.config import PROCESSED_DIR
from utils.logger import get_logger

logger = get_logger("cybercage.parser")

# Standard schema exported to both CSV and JSON
PACKET_FIELDS = [
    "packet_number",
    "timestamp",
    "timestamp_epoch",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "transport_protocol",
    "packet_length",
    "tcp_flags",
    "dns_query",
    "http_metadata",
    "is_malformed",
]

# TShark fields aligned positionally for tab-delimited streaming
TSHARK_EXTRACT_FIELDS = [
    "frame.number",          # 0
    "frame.time_epoch",      # 1
    "ip.src",                # 2
    "ipv6.src",              # 3
    "eth.src",               # 4
    "ip.dst",                # 5
    "ipv6.dst",              # 6
    "eth.dst",               # 7
    "tcp.srcport",           # 8
    "udp.srcport",           # 9
    "tcp.dstport",           # 10
    "udp.dstport",           # 11
    "_ws.col.Protocol",      # 12
    "ip.proto",              # 13
    "ipv6.nxt",              # 14
    "frame.len",             # 15
    "tcp.flags",             # 16
    "dns.qry.name",          # 17
    "dns.flags.response",    # 18
    "dns.flags.rcode",       # 19
    "http.request.method",   # 20
    "http.host",             # 21
    "http.request.uri",      # 22
    "http.response.code",    # 23
    "_ws.malformed",         # 24
]

IP_PROTO_MAP = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "47": "GRE",
    "50": "ESP",
    "58": "ICMPv6",
}

TCP_FLAG_BITS = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
]


def _first_val(raw: str) -> str:
    """Return the first value if TShark emits comma-separated tunneled fields."""
    if not raw:
        return ""
    return raw.split(",")[0].strip()


def _decode_tcp_flags(raw_flags: str) -> str:
    """Convert hex TCP flags (e.g. '0x0002') into readable names (e.g. 'SYN')."""
    val = _first_val(raw_flags)
    if not val:
        return ""
    try:
        flag_int = int(val, 16) if val.startswith("0x") else int(val)
    except ValueError:
        return val

    names = [name for bit, name in TCP_FLAG_BITS if flag_int & bit]
    return ",".join(names) if names else "NONE"


def _format_epoch(epoch_str: str) -> tuple[str, float]:
    """Convert epoch timestamp string to (ISO-8601 UTC string, float epoch)."""
    val = _first_val(epoch_str)
    if not val:
        return "", 0.0
    try:
        epoch_float = float(val)
        iso_ts = datetime.fromtimestamp(epoch_float, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S.%f"
        )[:-3]
        return iso_ts, round(epoch_float, 6)
    except (ValueError, OSError):
        return val, 0.0


def _safe_int(raw: str, default: int = 0) -> int:
    """Safely parse integer values such as ports or packet lengths."""
    val = _first_val(raw)
    if not val:
        return default
    try:
        return int(float(val))
    except ValueError:
        return default


def _build_dns_info(qname: str, is_resp: str, rcode: str) -> str:
    """Format DNS query and response metadata into a concise string."""
    domain = _first_val(qname)
    if not domain:
        return ""
    direction = "RESP" if _first_val(is_resp) == "1" else "QUERY"
    rc = _first_val(rcode)
    if direction == "RESP" and rc:
        rc_label = "NXDOMAIN" if rc == "3" else ("NOERROR" if rc == "0" else f"RCODE:{rc}")
        return f"{direction}:{domain} ({rc_label})"
    return f"{direction}:{domain}"


def _build_http_info(method: str, host: str, uri: str, status_code: str) -> str:
    """Format HTTP request or response metadata into a single string."""
    m = _first_val(method)
    h = _first_val(host)
    u = _first_val(uri)
    code = _first_val(status_code)

    parts = []
    if m:
        parts.append(m)
    if h and u:
        parts.append(f"{h}{u}")
    elif h:
        parts.append(h)
    elif u:
        parts.append(u)
    if code:
        parts.append(f"HTTP/{code}")
    return " ".join(parts)


def _parse_tshark_line(line: str) -> Optional[dict[str, Any]]:
    """Transform a single tab-separated TShark output line into a structured dict."""
    cols = line.rstrip("\r\n").split("\t")
    if len(cols) < len(TSHARK_EXTRACT_FIELDS):
        cols.extend([""] * (len(TSHARK_EXTRACT_FIELDS) - len(cols)))

    pkt_num = _safe_int(cols[0], default=-1)
    if pkt_num < 0:
        return None

    iso_ts, epoch_ts = _format_epoch(cols[1])

    # Source & Destination addresses (IPv4 -> IPv6 -> Ethernet MAC fallback)
    src_ip = _first_val(cols[2]) or _first_val(cols[3]) or _first_val(cols[4]) or "N/A"
    dst_ip = _first_val(cols[5]) or _first_val(cols[6]) or _first_val(cols[7]) or "N/A"

    # Source & Destination ports (TCP -> UDP -> 0 if non-port protocol)
    src_port = _safe_int(cols[8]) or _safe_int(cols[9])
    dst_port = _safe_int(cols[10]) or _safe_int(cols[11])

    protocol = _first_val(cols[12]) or "UNKNOWN"

    # Transport layer resolution
    proto_num = _first_val(cols[13]) or _first_val(cols[14])
    if cols[8] or cols[10]:
        transport = "TCP"
    elif cols[9] or cols[11]:
        transport = "UDP"
    elif proto_num in IP_PROTO_MAP:
        transport = IP_PROTO_MAP[proto_num]
    elif protocol.upper() in ("ARP", "ICMP", "ICMPV6", "IGMP"):
        transport = protocol.upper()
    else:
        transport = "OTHER"

    pkt_len = _safe_int(cols[15], default=0)
    tcp_flags = _decode_tcp_flags(cols[16])
    dns_query = _build_dns_info(cols[17], cols[18], cols[19])
    http_meta = _build_http_info(cols[20], cols[21], cols[22], cols[23])
    is_malformed = bool(_first_val(cols[24]))

    return {
        "packet_number": pkt_num,
        "timestamp": iso_ts,
        "timestamp_epoch": epoch_ts,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,
        "protocol": protocol,
        "transport_protocol": transport,
        "packet_length": pkt_len,
        "tcp_flags": tcp_flags,
        "dns_query": dns_query,
        "http_metadata": http_meta,
        "is_malformed": is_malformed,
    }


def _extract_with_scapy_stream(
    pcap_path: Path,
    csv_path: Path,
    json_path: Path,
    batch_size: int = 500,
) -> int:
    """
    Fallback streaming packet extractor using Scapy's PcapReader.
    Reads one packet at a time to avoid high RAM usage.
    """
    logger.info("Running Scapy streaming fallback parser on %s", pcap_path.name)
    total_count = 0
    batch: list[dict[str, Any]] = []

    with (
        open(csv_path, "w", newline="", encoding="utf-8") as csv_file,
        open(json_path, "w", encoding="utf-8") as json_file,
        PcapReader(str(pcap_path)) as reader,
    ):
        writer = csv.DictWriter(csv_file, fieldnames=PACKET_FIELDS)
        writer.writeheader()
        json_file.write("[\n")
        first_json = True

        for idx, pkt in enumerate(reader, start=1):
            try:
                epoch_ts = float(getattr(pkt, "time", 0.0))
                iso_ts = datetime.fromtimestamp(epoch_ts, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                )[:-3]

                src_ip, dst_ip = "N/A", "N/A"
                if pkt.haslayer(IP):
                    src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
                elif pkt.haslayer(IPv6):
                    src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst
                elif pkt.haslayer(ARP):
                    src_ip, dst_ip = pkt[ARP].psrc, pkt[ARP].pdst
                elif pkt.haslayer(Ether):
                    src_ip, dst_ip = pkt[Ether].src, pkt[Ether].dst

                src_port, dst_port = 0, 0
                transport, protocol, tcp_flags = "OTHER", "UNKNOWN", ""

                if pkt.haslayer(TCP):
                    transport = "TCP"
                    protocol = "TCP"
                    src_port = int(pkt[TCP].sport)
                    dst_port = int(pkt[TCP].dport)
                    tcp_flags = str(pkt[TCP].flags)
                elif pkt.haslayer(UDP):
                    transport = "UDP"
                    protocol = "UDP"
                    src_port = int(pkt[UDP].sport)
                    dst_port = int(pkt[UDP].dport)
                elif pkt.haslayer(ICMP):
                    transport = "ICMP"
                    protocol = "ICMP"
                elif pkt.haslayer(ARP):
                    transport = "ARP"
                    protocol = "ARP"

                dns_query = ""
                if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                    protocol = "DNS"
                    qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                    dns_query = f"QUERY:{qname}"

                record = {
                    "packet_number": idx,
                    "timestamp": iso_ts,
                    "timestamp_epoch": round(epoch_ts, 6),
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": src_port,
                    "destination_port": dst_port,
                    "protocol": protocol,
                    "transport_protocol": transport,
                    "packet_length": len(pkt),
                    "tcp_flags": tcp_flags,
                    "dns_query": dns_query,
                    "http_metadata": "",
                    "is_malformed": False,
                }

                batch.append(record)
                if not first_json:
                    json_file.write(",\n")
                json_file.write("  " + json.dumps(record))
                first_json = False
                total_count += 1

                if len(batch) >= batch_size:
                    writer.writerows(batch)
                    batch.clear()
            except Exception as exc:
                logger.warning("Skipping malformed packet #%d in Scapy fallback: %s", idx, exc)

        if batch:
            writer.writerows(batch)
        json_file.write("\n]\n")

    return total_count


def extract_packets(
    pcap_file: str | Path,
    output_dir: Optional[Path] = None,
    batch_size: int = 500,
    progress_callback: Optional[Callable[[int], None]] = None,
) -> dict[str, Any]:
    """
    Extract packet-level metadata from a PCAP/PCAPNG file using TShark streaming
    (with Scapy streaming fallback) and export to CSV and JSON.
    """
    pcap_path = Path(pcap_file).resolve()
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    target_dir = Path(output_dir) if output_dir else PROCESSED_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    stem = pcap_path.stem
    csv_path = target_dir / f"{stem}_packets.csv"
    json_path = target_dir / f"{stem}_packets.json"

    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        logger.warning("TShark binary not found; falling back to Scapy streaming parser.")
        count = _extract_with_scapy_stream(pcap_path, csv_path, json_path, batch_size)
        return {
            "engine": "scapy_stream",
            "packet_count": count,
            "malformed_count": 0,
            "csv_path": str(csv_path),
            "json_path": str(json_path),
        }

    cmd = [
        tshark_bin,
        "-n",  # Disable slow reverse-DNS name resolution
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    for field in TSHARK_EXTRACT_FIELDS:
        cmd.extend(["-e", field])

    logger.info("Starting TShark streaming extraction for %s", pcap_path.name)
    total_count = 0
    malformed_count = 0
    batch: list[dict[str, Any]] = []

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    try:
        with (
            open(csv_path, "w", newline="", encoding="utf-8") as csv_file,
            open(json_path, "w", encoding="utf-8") as json_file,
        ):
            writer = csv.DictWriter(csv_file, fieldnames=PACKET_FIELDS)
            writer.writeheader()
            json_file.write("[\n")
            first_json = True

            assert process.stdout is not None
            for raw_line in process.stdout:
                record = _parse_tshark_line(raw_line)
                if record is None:
                    continue

                if record["is_malformed"]:
                    malformed_count += 1

                batch.append(record)
                if not first_json:
                    json_file.write(",\n")
                json_file.write("  " + json.dumps(record))
                first_json = False
                total_count += 1

                if len(batch) >= batch_size:
                    writer.writerows(batch)
                    batch.clear()
                    if progress_callback:
                        progress_callback(total_count)

            if batch:
                writer.writerows(batch)
                batch.clear()

            json_file.write("\n]\n")

        stderr_output = process.stderr.read().strip() if process.stderr else ""
        return_code = process.wait(timeout=30)

        if return_code != 0 and total_count == 0:
            logger.warning(
                "TShark exited with code %d (%s). Falling back to Scapy.",
                return_code,
                stderr_output,
            )
            count = _extract_with_scapy_stream(pcap_path, csv_path, json_path, batch_size)
            return {
                "engine": "scapy_stream",
                "packet_count": count,
                "malformed_count": 0,
                "csv_path": str(csv_path),
                "json_path": str(json_path),
            }

        if stderr_output:
            logger.info("TShark stderr notice: %s", stderr_output)

    finally:
        if process.poll() is None:
            process.kill()

    logger.info(
        "Extraction complete for %s: %d packets (%d malformed) -> CSV & JSON saved.",
        pcap_path.name,
        total_count,
        malformed_count,
    )
    return {
        "engine": "tshark_stream",
        "packet_count": total_count,
        "malformed_count": malformed_count,
        "csv_path": str(csv_path),
        "json_path": str(json_path),
    }
