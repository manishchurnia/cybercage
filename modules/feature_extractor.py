import json
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pandas as pd

from modules.traffic_analyzer import _to_native, classify_ip_scope, preprocess_packets
from utils.config import PROCESSED_DIR
from utils.logger import get_logger

logger = get_logger("cybercage.features")

FEATURE_SECURITY_MAPPING = {
    "unique_dst_ports": "Identifies vertical port scanning and service enumeration.",
    "unique_dst_ips": "Identifies horizontal network sweeps and worm propagation.",
    "connection_count": "Distinguishes distinct sessions from high-volume single-session transfers.",
    "tcp_syn_count / rst_count": "Detects half-open SYN scans, SYN floods, and rejected connections.",
    "inter_arrival_std_sec": "Low variance in session intervals reveals automated C2 malware beaconing.",
    "outbound_to_inbound_ratio": "High outbound asymmetry to external hosts indicates potential data exfiltration.",
    "max_dns_domain_len": "Unusually long DNS subdomains indicate DNS tunneling or DGA activity.",
}


def _compute_session_intervals(group: pd.DataFrame) -> tuple[float, float, int]:
    """
    Compute inter-arrival mean and std dev (seconds) across logical session starts
    (TCP SYN packets without ACK, or distinct ephemeral source-port starts, or non-TCP packets).
    Returns (mean_interval_sec, std_interval_sec, session_start_count).
    """
    if group.empty:
        return 0.0, 0.0, 0

    transport = group["transport_protocol"].iloc[0]
    if transport == "TCP":
        syn_starts = group[
            group["tcp_flags"].apply(lambda f: "SYN" in f.split(",") and "ACK" not in f.split(","))
        ]
        if len(syn_starts) >= 2:
            times = np.sort(syn_starts["timestamp_epoch"].to_numpy(dtype=float))
        else:
            # Fallback: first packet observed per ephemeral source_port
            first_per_sport = group.groupby("source_port", as_index=False)["timestamp_epoch"].min()
            times = np.sort(first_per_sport["timestamp_epoch"].to_numpy(dtype=float))
    else:
        times = np.sort(group["timestamp_epoch"].to_numpy(dtype=float))

    session_count = int(len(times))
    if session_count < 2:
        return 0.0, 0.0, session_count

    deltas = np.diff(times)
    # Filter out zero-second sub-millisecond retransmissions if periodic intervals exist
    positive_deltas = deltas[deltas > 0.05]
    target_deltas = positive_deltas if len(positive_deltas) >= 2 else deltas

    mean_dt = float(np.mean(target_deltas))
    std_dt = float(np.std(target_deltas))
    return round(mean_dt, 4), round(std_dt, 4), session_count


def extract_features(
    csv_path: str | Path,
    output_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Extract host-level and flow-level behavioral features from preprocessed packet data.
    Saves structured features to processed/<stem>_features.json.
    """
    df = preprocess_packets(csv_path)
    target_dir = Path(output_dir) if output_dir else PROCESSED_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    stem = Path(csv_path).stem.replace("_packets", "")
    features_json_path = target_dir / f"{stem}_features.json"

    if df.empty:
        empty_res = {
            "ip_features": [],
            "flow_features": [],
            "feature_security_mapping": FEATURE_SECURITY_MAPPING,
            "features_json_path": str(features_json_path),
        }
        features_json_path.write_text(json.dumps(empty_res, indent=2), encoding="utf-8")
        return empty_res

    ip_df = df[df["src_ip_scope"] != "non_ip"].copy()

    # Pre-calculate inbound bytes per IP so we can compute outbound/inbound ratios
    inbound_bytes_map = (
        df[df["dst_ip_scope"] != "non_ip"]
        .groupby("destination_ip")["packet_length"]
        .sum()
        .to_dict()
    )

    ip_features: list[dict[str, Any]] = []
    for src_ip, grp in ip_df.groupby("source_ip"):
        pkt_count = int(len(grp))
        outbound_bytes = int(grp["packet_length"].sum())
        inbound_bytes = int(inbound_bytes_map.get(src_ip, 0))
        out_in_ratio = round(outbound_bytes / max(1, inbound_bytes), 2)

        t_min = float(grp["timestamp_epoch"].min())
        t_max = float(grp["timestamp_epoch"].max())
        active_duration = round(max(0.0, t_max - t_min), 4)

        valid_dst_ports = grp.loc[grp["destination_port"] > 0, "destination_port"]
        unique_dst_ports = int(valid_dst_ports.nunique())
        unique_dst_ips = int(grp["destination_ip"].nunique())

        # Distinct connections (5-tuple sessions) vs raw packet count
        conn_tuples = grp.drop_duplicates(
            subset=["destination_ip", "source_port", "destination_port", "transport_protocol"]
        )
        connection_count = int(len(conn_tuples))
        conn_freq = round(connection_count / active_duration, 3) if active_duration > 0 else float(connection_count)
        pkt_freq = round(pkt_count / active_duration, 3) if active_duration > 0 else float(pkt_count)

        # TCP flag indicators
        tcp_grp = grp[grp["transport_protocol"] == "TCP"]
        if tcp_grp.empty:
            syn_count = syn_ack_count = rst_count = 0
        else:
            syn_count = int(
                tcp_grp["tcp_flags"].apply(lambda f: "SYN" in f.split(",") and "ACK" not in f.split(",")).astype(bool).sum()
            )
            syn_ack_count = int(
                tcp_grp["tcp_flags"].apply(lambda f: "SYN" in f.split(",") and "ACK" in f.split(",")).astype(bool).sum()
            )
            rst_count = int(tcp_grp["tcp_flags"].apply(lambda f: "RST" in f.split(",")).astype(bool).sum())

        # Packet length statistics
        pkt_lens = grp["packet_length"].to_numpy(dtype=float)
        pkt_len_mean = round(float(np.mean(pkt_lens)), 2)
        pkt_len_std = round(float(np.std(pkt_lens)), 2)
        pkt_len_max = int(np.max(pkt_lens))

        # DNS features for this host
        dns_grp = grp[(grp["protocol"] == "DNS") | (grp["dns_query"] != "")]
        dns_query_count = int(len(dns_grp))
        domains = (
            dns_grp["dns_query"]
            .str.replace(r"^(QUERY|RESP):", "", regex=True)
            .str.replace(r"\s*\(.*\)$", "", regex=True)
            .str.strip()
        )
        domains = domains[domains != ""]
        max_domain_len = int(domains.str.len().max()) if not domains.empty else 0
        avg_domain_len = round(float(domains.str.len().mean()), 2) if not domains.empty else 0.0

        # External destination bytes sent by this host
        ext_outbound_bytes = int(grp.loc[grp["dst_ip_scope"] == "external", "packet_length"].sum())

        ip_features.append(
            {
                "source_ip": src_ip,
                "ip_scope": classify_ip_scope(str(src_ip)),
                "packet_count": pkt_count,
                "connection_count": connection_count,
                "packet_frequency_pps": pkt_freq,
                "connection_frequency_cps": conn_freq,
                "unique_dst_ips": unique_dst_ips,
                "unique_dst_ports": unique_dst_ports,
                "outbound_bytes": outbound_bytes,
                "inbound_bytes": inbound_bytes,
                "ext_outbound_bytes": ext_outbound_bytes,
                "outbound_to_inbound_ratio": out_in_ratio,
                "pkt_len_mean": pkt_len_mean,
                "pkt_len_std": pkt_len_std,
                "pkt_len_max": pkt_len_max,
                "tcp_syn_count": syn_count,
                "tcp_syn_ack_count": syn_ack_count,
                "tcp_rst_count": rst_count,
                "dns_query_count": dns_query_count,
                "max_dns_domain_len": max_domain_len,
                "avg_dns_domain_len": avg_domain_len,
                "active_duration_sec": active_duration,
            }
        )

    ip_features.sort(key=lambda r: (r["packet_count"], r["outbound_bytes"]), reverse=True)

    # Flow-level features grouped by (source_ip, destination_ip, destination_port, transport_protocol)
    flow_features: list[dict[str, Any]] = []
    flow_keys = ["source_ip", "destination_ip", "destination_port", "transport_protocol"]
    for (src_ip, dst_ip, dst_port, transport), fgrp in ip_df.groupby(flow_keys):
        pkt_count = int(len(fgrp))
        total_bytes = int(fgrp["packet_length"].sum())
        f_start = float(fgrp["timestamp_epoch"].min())
        f_end = float(fgrp["timestamp_epoch"].max())
        flow_duration = round(max(0.0, f_end - f_start), 4)

        mean_dt, std_dt, session_starts = _compute_session_intervals(fgrp)
        cv_dt = round(std_dt / mean_dt, 4) if mean_dt > 0 else 0.0

        flow_features.append(
            {
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "src_ip_scope": classify_ip_scope(str(src_ip)),
                "dst_ip_scope": classify_ip_scope(str(dst_ip)),
                "destination_port": int(dst_port),
                "transport_protocol": transport,
                "packet_count": pkt_count,
                "session_count": session_starts,
                "total_bytes": total_bytes,
                "flow_duration_sec": flow_duration,
                "inter_arrival_mean_sec": mean_dt,
                "inter_arrival_std_sec": std_dt,
                "inter_arrival_cv": cv_dt,
            }
        )

    flow_features.sort(key=lambda r: (r["packet_count"], r["total_bytes"]), reverse=True)

    result = _to_native(
        {
            "ip_features": ip_features,
            "flow_features": flow_features,
            "feature_security_mapping": FEATURE_SECURITY_MAPPING,
            "features_json_path": str(features_json_path),
        }
    )

    features_json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    logger.info(
        "Feature extraction complete: %d host profiles, %d flow profiles -> %s",
        len(ip_features),
        len(flow_features),
        features_json_path.name,
    )
    return result
