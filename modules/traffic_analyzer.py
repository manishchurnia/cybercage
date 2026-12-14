import ipaddress
import json
import math
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pandas as pd

from utils.config import PROCESSED_DIR
from utils.logger import get_logger

logger = get_logger("cybercage.analyzer")

COMMON_PORT_SERVICES = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5353: "mDNS",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def _to_native(obj: Any) -> Any:
    """Recursively convert NumPy/Pandas scalar types into JSON-safe Python natives."""
    if isinstance(obj, dict):
        return {str(k): _to_native(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_native(v) for v in obj]
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        val = float(obj)
        return 0.0 if (math.isnan(val) or math.isinf(val)) else round(val, 6)
    if isinstance(obj, (np.bool_,)):
        return bool(obj)
    if pd.isna(obj):
        return ""
    return obj


def classify_ip_scope(addr: str) -> str:
    """
    Classify an address string as 'internal', 'external', 'multicast_broadcast', or 'non_ip'.
    Supports both IPv4 and IPv6 safely.
    """
    if not addr or addr in ("N/A", "UNKNOWN"):
        return "non_ip"
    clean = str(addr).strip()
    if clean.lower() in ("ff:ff:ff:ff:ff:ff", "255.255.255.255"):
        return "multicast_broadcast"
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            return "multicast_broadcast"
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return "internal"
        return "external"
    except ValueError:
        return "non_ip"


def preprocess_packets(
    csv_path: str | Path,
    chunksize: int = 50_000,
    exclude_malformed: bool = False,
) -> pd.DataFrame:
    """
    Load extracted packet CSV safely (using chunked reading for large captures),
    normalize missing values, classify IP scopes, and preserve flow/timestamp integrity.
    """
    path = Path(csv_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Packet CSV not found: {path}")

    chunks: list[pd.DataFrame] = []
    for chunk in pd.read_csv(path, chunksize=chunksize, low_memory=False):
        chunks.append(chunk)

    if not chunks:
        return pd.DataFrame()

    df = pd.concat(chunks, ignore_index=True)
    if df.empty:
        return df

    str_cols = [
        "timestamp",
        "source_ip",
        "destination_ip",
        "protocol",
        "transport_protocol",
        "tcp_flags",
        "dns_query",
        "http_metadata",
    ]
    for col in str_cols:
        if col in df.columns:
            df[col] = df[col].fillna("").astype(str).str.strip()
        else:
            df[col] = ""

    df["source_ip"] = df["source_ip"].replace("", "N/A")
    df["destination_ip"] = df["destination_ip"].replace("", "N/A")
    df["protocol"] = df["protocol"].replace("", "UNKNOWN").str.upper()
    df["transport_protocol"] = df["transport_protocol"].replace("", "OTHER").str.upper()

    for num_col in ("packet_number", "source_port", "destination_port", "packet_length"):
        if num_col in df.columns:
            df[num_col] = pd.to_numeric(df[num_col], errors="coerce").fillna(0).astype(int)
        else:
            df[num_col] = 0

    df["timestamp_epoch"] = pd.to_numeric(df.get("timestamp_epoch", 0.0), errors="coerce").fillna(0.0)
    df["is_malformed"] = df.get("is_malformed", False).fillna(False).astype(bool)

    if exclude_malformed:
        df = df[~df["is_malformed"]].copy()

    df = df.sort_values(["timestamp_epoch", "packet_number"], kind="mergesort").reset_index(drop=True)

    dup_subset = [
        "timestamp_epoch",
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "packet_length",
        "tcp_flags",
    ]
    df["is_exact_duplicate"] = df.duplicated(subset=dup_subset, keep="first")

    unique_addrs = set(df["source_ip"].unique()).union(set(df["destination_ip"].unique()))
    scope_map = {addr: classify_ip_scope(addr) for addr in unique_addrs}
    df["src_ip_scope"] = df["source_ip"].map(scope_map)
    df["dst_ip_scope"] = df["destination_ip"].map(scope_map)

    start_epoch = float(df["timestamp_epoch"].min()) if not df.empty else 0.0
    df["relative_time_sec"] = (df["timestamp_epoch"] - start_epoch).round(6)

    return df


def _choose_bucket_seconds(duration_sec: float) -> int:
    """Select an appropriate time-window interval based on total capture duration."""
    if duration_sec <= 60:
        return 1
    if duration_sec <= 600:
        return 10
    if duration_sec <= 3600:
        return 60
    return 300


def analyze_traffic(
    csv_path: str | Path,
    output_dir: Optional[Path] = None,
    top_n: int = 10,
) -> dict[str, Any]:
    """
    Compute comprehensive traffic statistics from extracted packet CSV
    and save structured summary JSON to processed/.
    """
    df = preprocess_packets(csv_path)
    target_dir = Path(output_dir) if output_dir else PROCESSED_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    stem = Path(csv_path).stem.replace("_packets", "")
    summary_json_path = target_dir / f"{stem}_traffic_summary.json"

    if df.empty:
        empty_summary = {
            "total_packets": 0,
            "total_bytes": 0,
            "capture_duration_sec": 0.0,
            "unique_source_ips": 0,
            "unique_destination_ips": 0,
            "unique_destination_ports": 0,
            "protocol_distribution": [],
            "top_source_ips": [],
            "top_destination_ips": [],
            "top_destination_ports": [],
            "ip_traffic_volume": [],
            "time_series": [],
            "connection_stats": {},
            "tcp_stats": {},
            "dns_stats": {},
            "summary_json_path": str(summary_json_path),
        }
        summary_json_path.write_text(json.dumps(empty_summary, indent=2), encoding="utf-8")
        return empty_summary

    total_packets = int(len(df))
    total_bytes = int(df["packet_length"].sum())
    min_epoch = float(df["timestamp_epoch"].min())
    max_epoch = float(df["timestamp_epoch"].max())
    duration_sec = round(max(0.0, max_epoch - min_epoch), 3)

    ip_src_df = df[df["src_ip_scope"] != "non_ip"]
    ip_dst_df = df[df["dst_ip_scope"] != "non_ip"]

    unique_src_ips = int(ip_src_df["source_ip"].nunique())
    unique_dst_ips = int(ip_dst_df["destination_ip"].nunique())
    external_ips = sorted(
        set(df.loc[df["src_ip_scope"] == "external", "source_ip"]).union(
            set(df.loc[df["dst_ip_scope"] == "external", "destination_ip"])
        )
    )

    valid_ports_df = df[df["destination_port"] > 0]
    unique_dst_ports = int(valid_ports_df["destination_port"].nunique())

    proto_grp = (
        df.groupby("protocol", as_index=False)
        .agg(packet_count=("packet_number", "count"), total_bytes=("packet_length", "sum"))
        .sort_values("packet_count", ascending=False)
    )
    proto_grp["percentage"] = ((proto_grp["packet_count"] / total_packets) * 100).round(2)
    protocol_distribution = proto_grp.to_dict(orient="records")

    top_src = (
        ip_src_df.groupby(["source_ip", "src_ip_scope"], as_index=False)
        .agg(
            packet_count=("packet_number", "count"),
            total_bytes=("packet_length", "sum"),
            unique_destinations=("destination_ip", "nunique"),
            unique_dst_ports=("destination_port", lambda s: int(s[s > 0].nunique())),
        )
        .sort_values(["packet_count", "total_bytes"], ascending=False)
        .head(top_n)
    )
    top_source_ips = top_src.to_dict(orient="records")

    top_dst = (
        ip_dst_df.groupby(["destination_ip", "dst_ip_scope"], as_index=False)
        .agg(
            packet_count=("packet_number", "count"),
            total_bytes=("packet_length", "sum"),
            unique_sources=("source_ip", "nunique"),
            unique_dst_ports=("destination_port", lambda s: int(s[s > 0].nunique())),
        )
        .sort_values(["packet_count", "total_bytes"], ascending=False)
        .head(top_n)
    )
    top_destination_ips = top_dst.to_dict(orient="records")

    top_ports_df = (
        valid_ports_df.groupby(["destination_port", "transport_protocol"], as_index=False)
        .agg(
            packet_count=("packet_number", "count"),
            total_bytes=("packet_length", "sum"),
            unique_sources=("source_ip", "nunique"),
        )
        .sort_values("packet_count", ascending=False)
        .head(top_n)
    )
    top_ports_df["service"] = top_ports_df["destination_port"].map(
        lambda p: COMMON_PORT_SERVICES.get(int(p), "Unknown/Custom")
    )
    top_destination_ports = top_ports_df.to_dict(orient="records")

    out_vol = ip_src_df.groupby("source_ip").agg(
        outbound_packets=("packet_number", "count"),
        outbound_bytes=("packet_length", "sum"),
    )
    in_vol = ip_dst_df.groupby("destination_ip").agg(
        inbound_packets=("packet_number", "count"),
        inbound_bytes=("packet_length", "sum"),
    )
    vol_df = out_vol.join(in_vol, how="outer").fillna(0).astype(int)
    vol_df["total_packets"] = vol_df["outbound_packets"] + vol_df["inbound_packets"]
    vol_df["total_bytes"] = vol_df["outbound_bytes"] + vol_df["inbound_bytes"]
    vol_df.index.name = "ip_address"
    vol_df = vol_df.reset_index()
    vol_df["scope"] = vol_df["ip_address"].map(classify_ip_scope)
    vol_df = vol_df.sort_values("total_bytes", ascending=False).head(top_n * 2)
    ip_traffic_volume = vol_df.to_dict(orient="records")

    bucket_sec = _choose_bucket_seconds(duration_sec)
    df["time_bucket_sec"] = (np.floor(df["relative_time_sec"] / bucket_sec) * bucket_sec).astype(int)
    ts_grp = (
        df.groupby("time_bucket_sec", as_index=False)
        .agg(
            packet_count=("packet_number", "count"),
            total_bytes=("packet_length", "sum"),
            unique_sources=("source_ip", "nunique"),
        )
        .sort_values("time_bucket_sec")
    )
    ts_grp["packets_per_sec"] = (ts_grp["packet_count"] / bucket_sec).round(2)
    time_series = ts_grp.to_dict(orient="records")

    flow_cols = ["source_ip", "destination_ip", "destination_port", "transport_protocol"]
    unique_flows = int(df.drop_duplicates(subset=flow_cols).shape[0])
    conn_rate = round(unique_flows / duration_sec, 2) if duration_sec > 0 else float(unique_flows)

    tcp_df = df[df["transport_protocol"] == "TCP"]
    if tcp_df.empty:
        syn_only = syn_ack = rst_count = fin_count = 0
    else:
        flags_series = tcp_df["tcp_flags"]
        syn_only = int(flags_series.apply(lambda f: "SYN" in f.split(",") and "ACK" not in f.split(",")).astype(bool).sum())
        syn_ack = int(flags_series.apply(lambda f: "SYN" in f.split(",") and "ACK" in f.split(",")).astype(bool).sum())
        rst_count = int(flags_series.apply(lambda f: "RST" in f.split(",")).astype(bool).sum())
        fin_count = int(flags_series.apply(lambda f: "FIN" in f.split(",")).astype(bool).sum())

    tcp_stats = {
        "total_tcp_packets": int(len(tcp_df)),
        "syn_packets": syn_only,
        "syn_ack_packets": syn_ack,
        "rst_packets": rst_count,
        "fin_packets": fin_count,
        "unanswered_syn_ratio": round(syn_only / max(1, syn_ack), 2) if syn_only > 0 else 0.0,
    }

    dns_df = df[(df["protocol"] == "DNS") | (df["dns_query"] != "")]
    dns_queries = dns_df[dns_df["dns_query"].str.startswith("QUERY:")]
    dns_responses = dns_df[dns_df["dns_query"].str.startswith("RESP:")]
    nxdomain_count = int(dns_df["dns_query"].str.contains("NXDOMAIN", case=False, na=False).sum())

    extracted_domains = (
        dns_df["dns_query"]
        .str.replace(r"^(QUERY|RESP):", "", regex=True)
        .str.replace(r"\s*\(.*\)$", "", regex=True)
        .str.strip()
    )
    extracted_domains = extracted_domains[extracted_domains != ""]
    top_domains = [
        {"domain": dom, "count": int(cnt)}
        for dom, cnt in extracted_domains.value_counts().head(top_n).items()
    ]

    dns_stats = {
        "total_dns_packets": int(len(dns_df)),
        "query_count": int(len(dns_queries)),
        "response_count": int(len(dns_responses)),
        "nxdomain_count": nxdomain_count,
        "unique_domains": int(extracted_domains.nunique()),
        "top_domains": top_domains,
    }

    summary = _to_native(
        {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "capture_duration_sec": duration_sec,
            "avg_packets_per_sec": round(total_packets / duration_sec, 2) if duration_sec > 0 else float(total_packets),
            "unique_source_ips": unique_src_ips,
            "unique_destination_ips": unique_dst_ips,
            "unique_destination_ports": unique_dst_ports,
            "external_ip_count": len(external_ips),
            "external_ips": external_ips[:50],
            "duplicate_packet_count": int(df["is_exact_duplicate"].sum()),
            "malformed_packet_count": int(df["is_malformed"].sum()),
            "time_bucket_sec": bucket_sec,
            "protocol_distribution": protocol_distribution,
            "top_source_ips": top_source_ips,
            "top_destination_ips": top_destination_ips,
            "top_destination_ports": top_destination_ports,
            "ip_traffic_volume": ip_traffic_volume,
            "time_series": time_series,
            "connection_stats": {
                "unique_flow_tuples": unique_flows,
                "flows_per_sec": conn_rate,
            },
            "tcp_stats": tcp_stats,
            "dns_stats": dns_stats,
            "summary_json_path": str(summary_json_path),
        }
    )

    summary_json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    logger.info(
        "Traffic analysis complete: %d packets, %d bytes, %d unique flows -> %s",
        total_packets,
        total_bytes,
        unique_flows,
        summary_json_path.name,
    )
    return summary
