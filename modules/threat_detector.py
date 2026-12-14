import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pandas as pd

from modules.feature_extractor import extract_features
from modules.traffic_analyzer import _to_native, analyze_traffic, preprocess_packets
from utils.config import DEFAULT_THRESHOLDS, PROCESSED_DIR
from utils.logger import get_logger

logger = get_logger("cybercage.detector")

SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a domain label to spot encoded/DGA strings."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values()),
        3,
    )


def _detect_port_scanning(
    df: pd.DataFrame,
    ip_features: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Rule A: Detect vertical/horizontal port scanning using time windows and TCP flags."""
    findings: list[dict[str, Any]] = []
    port_thresh = int(thresholds["port_scan_unique_ports"])
    window_sec = float(thresholds["port_scan_window_sec"])

    ip_df = df[(df["src_ip_scope"] != "non_ip") & (df["destination_port"] > 0)].copy()
    if ip_df.empty:
        return findings

    feat_map = {h["source_ip"]: h for h in ip_features}

    for src_ip, grp in ip_df.groupby("source_ip"):
        grp = grp.sort_values("timestamp_epoch")
        times = grp["timestamp_epoch"].to_numpy(dtype=float)
        ports = grp["destination_port"].to_numpy(dtype=int)
        dsts = grp["destination_ip"].to_numpy(dtype=str)

        # Sliding window to find peak unique destination ports within window_sec
        max_win_ports = 0
        peak_ports_sample: list[int] = []
        peak_targets: set[str] = set()
        left = 0
        for right in range(len(times)):
            while times[right] - times[left] > window_sec:
                left += 1
            win_ports = set(ports[left : right + 1].tolist())
            if len(win_ports) > max_win_ports:
                max_win_ports = len(win_ports)
                peak_ports_sample = sorted(win_ports)[:15]
                peak_targets = set(dsts[left : right + 1].tolist())

        host = feat_map.get(src_ip, {})
        syn_count = int(host.get("tcp_syn_count", 0))
        syn_ack_count = int(host.get("tcp_syn_ack_count", 0))
        rst_count = int(host.get("tcp_rst_count", 0))
        total_conns = int(host.get("connection_count", len(grp)))

        # Require both multi-port spread AND connection/SYN/RST corroboration
        has_scan_flags = (syn_count >= max(5, port_thresh // 2) and syn_count > syn_ack_count) or (rst_count >= 5)
        if max_win_ports >= port_thresh and (has_scan_flags or total_conns >= port_thresh):
            if max_win_ports >= port_thresh * 4 and has_scan_flags:
                severity = "Critical"
            elif max_win_ports >= port_thresh and has_scan_flags:
                severity = "High"
            else:
                severity = "Medium"

            confidence = "High" if (has_scan_flags and max_win_ports >= port_thresh) else "Medium"
            target_str = ", ".join(sorted(peak_targets)[:5])
            if len(peak_targets) > 5:
                target_str += f" (+{len(peak_targets) - 5} more)"

            findings.append(
                {
                    "category": "Port Scanning",
                    "source_ip": str(src_ip),
                    "destination_ip": target_str or "Multiple",
                    "severity": severity,
                    "confidence": confidence,
                    "observed_behavior": (
                        f"Host {src_ip} initiated connections across {max_win_ports} unique destination ports "
                        f"within a {int(window_sec)}s window (SYN={syn_count}, SYN-ACK={syn_ack_count}, RST={rst_count})."
                    ),
                    "inferred_threat": (
                        "Potential network reconnaissance / port enumeration activity probing for open services."
                    ),
                    "evidence": {
                        "unique_ports_in_window": max_win_ports,
                        "window_seconds": int(window_sec),
                        "sample_destination_ports": peak_ports_sample,
                        "target_hosts_count": len(peak_targets),
                        "tcp_syn_count": syn_count,
                        "tcp_syn_ack_count": syn_ack_count,
                        "tcp_rst_count": rst_count,
                    },
                }
            )
    return findings


def _detect_ddos(
    df: pd.DataFrame,
    traffic_summary: dict[str, Any],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Rule B: Detect high-rate packet surges and multi-source flooding toward a destination."""
    findings: list[dict[str, Any]] = []
    pps_thresh = float(thresholds["ddos_packets_per_sec"])
    src_thresh = int(thresholds["ddos_unique_sources"])

    ip_dst_df = df[df["dst_ip_scope"] != "non_ip"].copy()
    if ip_dst_df.empty:
        return findings

    duration = max(1.0, float(traffic_summary.get("capture_duration_sec", 1.0)))
    ts_series = traffic_summary.get("time_series", [])
    bucket_rates = [float(b.get("packets_per_sec", 0.0)) for b in ts_series]
    peak_pps = max(bucket_rates) if bucket_rates else 0.0
    median_pps = float(np.median(bucket_rates)) if bucket_rates else 0.0

    for dst_ip, grp in ip_dst_df.groupby("destination_ip"):
        pkt_count = int(len(grp))
        total_bytes = int(grp["packet_length"].sum())
        unique_sources = int(grp["source_ip"].nunique())
        dst_pps = round(pkt_count / duration, 2)

        tcp_grp = grp[grp["transport_protocol"] == "TCP"]
        if tcp_grp.empty:
            syn_only = 0
            syn_ack = 0
        else:
            syn_only = int(
                tcp_grp["tcp_flags"].apply(lambda f: "SYN" in f.split(",") and "ACK" not in f.split(",")).astype(bool).sum()
            )
            syn_ack = int(
                tcp_grp["tcp_flags"].apply(lambda f: "SYN" in f.split(",") and "ACK" in f.split(",")).astype(bool).sum()
            )

        high_rate = dst_pps >= pps_thresh or peak_pps >= pps_thresh
        multi_source = unique_sources >= src_thresh
        syn_flood_pattern = syn_only >= 100 and syn_only > (syn_ack * 5)
        spike_pattern = peak_pps >= max(100.0, median_pps * 4.0) and pkt_count >= 200

        # Require at least two corroborating flooding indicators
        signals = sum([high_rate, multi_source, syn_flood_pattern, spike_pattern])
        if signals >= 2:
            if high_rate and (multi_source or syn_flood_pattern):
                severity = "Critical"
                confidence = "High"
            else:
                severity = "High"
                confidence = "Medium"

            findings.append(
                {
                    "category": "Possible DDoS / Traffic Flood",
                    "source_ip": f"{unique_sources} unique sources",
                    "destination_ip": str(dst_ip),
                    "severity": severity,
                    "confidence": confidence,
                    "observed_behavior": (
                        f"Destination {dst_ip} received {pkt_count:,} packets ({total_bytes:,} bytes) "
                        f"from {unique_sources} unique sources (avg {dst_pps} pps, peak {peak_pps} pps, SYN={syn_only})."
                    ),
                    "inferred_threat": (
                        "Potential volumetric or SYN-based Denial-of-Service (DoS/DDoS) flooding targeting availability."
                    ),
                    "evidence": {
                        "total_packets_to_target": pkt_count,
                        "total_bytes_to_target": total_bytes,
                        "unique_source_count": unique_sources,
                        "avg_packets_per_sec": dst_pps,
                        "peak_window_pps": peak_pps,
                        "unanswered_syn_count": syn_only,
                    },
                }
            )
    return findings


def _detect_beaconing(
    flow_features: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Rule C: Detect periodic automated callbacks with low inter-arrival variance."""
    findings: list[dict[str, Any]] = []
    min_conns = int(thresholds["beaconing_min_connections"])
    max_std = float(thresholds["beaconing_interval_std_max"])

    for flow in flow_features:
        if flow.get("dst_ip_scope") in ("multicast_broadcast", "non_ip"):
            continue

        sessions = int(flow.get("session_count", 0))
        mean_dt = float(flow.get("inter_arrival_mean_sec", 0.0))
        std_dt = float(flow.get("inter_arrival_std_sec", 0.0))
        cv = float(flow.get("inter_arrival_cv", 1.0))

        # Require repeated sessions, meaningful interval (>=0.5s), and low jitter
        if sessions >= min_conns and mean_dt >= 0.5 and (std_dt <= max_std or cv <= 0.15):
            is_external = flow.get("dst_ip_scope") == "external"
            if is_external and cv <= 0.05 and sessions >= min_conns * 2:
                severity = "High"
            elif is_external or cv <= 0.05:
                severity = "Medium"
            else:
                severity = "Low"

            confidence = "High" if (cv <= 0.05 and sessions >= min_conns) else "Medium"

            findings.append(
                {
                    "category": "Possible Malware Beaconing",
                    "source_ip": str(flow["source_ip"]),
                    "destination_ip": f"{flow['destination_ip']}:{flow['destination_port']}",
                    "severity": severity,
                    "confidence": confidence,
                    "observed_behavior": (
                        f"Host {flow['source_ip']} initiated {sessions} recurring {flow['transport_protocol']} sessions "
                        f"to {flow['destination_ip']}:{flow['destination_port']} at regular ~{mean_dt:.2f}s intervals "
                        f"(std dev: {std_dt:.3f}s, jitter CV: {cv:.3f})."
                    ),
                    "inferred_threat": (
                        "Potential Command-and-Control (C2) malware beaconing or automated heartbeat polling."
                    ),
                    "evidence": {
                        "session_count": sessions,
                        "destination_port": int(flow["destination_port"]),
                        "transport_protocol": flow["transport_protocol"],
                        "mean_interval_sec": mean_dt,
                        "std_interval_sec": std_dt,
                        "jitter_cv": cv,
                        "total_bytes": int(flow.get("total_bytes", 0)),
                    },
                }
            )
    return findings


def _detect_exfiltration(
    ip_features: list[dict[str, Any]],
    flow_features: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Rule D: Detect large asymmetric outbound data transfers to external destinations."""
    findings: list[dict[str, Any]] = []
    byte_thresh = int(thresholds["exfil_outbound_bytes"])
    ratio_thresh = float(thresholds["exfil_outbound_ratio"])

    for host in ip_features:
        if host.get("ip_scope") != "internal":
            continue

        ext_out = int(host.get("ext_outbound_bytes", 0))
        total_out = int(host.get("outbound_bytes", 0))
        total_in = int(host.get("inbound_bytes", 0))
        ratio = float(host.get("outbound_to_inbound_ratio", 0.0))

        # Require both high external outbound volume AND asymmetric upload-to-download ratio
        if ext_out >= byte_thresh and ratio >= ratio_thresh:
            src_ip = str(host["source_ip"])
            top_ext_flows = [
                f
                for f in flow_features
                if f["source_ip"] == src_ip and f.get("dst_ip_scope") == "external"
            ]
            top_ext_flows.sort(key=lambda x: x.get("total_bytes", 0), reverse=True)
            primary_dst = (
                f"{top_ext_flows[0]['destination_ip']}:{top_ext_flows[0]['destination_port']}"
                if top_ext_flows
                else "External Destination"
            )

            severity = "Critical" if ext_out >= byte_thresh * 5 else "High"
            confidence = "High" if ratio >= ratio_thresh * 2 else "Medium"

            findings.append(
                {
                    "category": "Possible Data Exfiltration",
                    "source_ip": src_ip,
                    "destination_ip": primary_dst,
                    "severity": severity,
                    "confidence": confidence,
                    "observed_behavior": (
                        f"Internal host {src_ip} transmitted {ext_out:,} bytes externally "
                        f"(total outbound {total_out:,} B vs inbound {total_in:,} B, ratio {ratio:.2f}x)."
                    ),
                    "inferred_threat": (
                        "Potential unauthorized data staging or outbound data exfiltration to an external server."
                    ),
                    "evidence": {
                        "external_outbound_bytes": ext_out,
                        "total_outbound_bytes": total_out,
                        "total_inbound_bytes": total_in,
                        "outbound_to_inbound_ratio": ratio,
                        "top_external_destinations": [
                            {
                                "destination": f"{f['destination_ip']}:{f['destination_port']}",
                                "bytes": int(f["total_bytes"]),
                            }
                            for f in top_ext_flows[:3]
                        ],
                    },
                }
            )
    return findings


def _detect_dns_anomalies(
    df: pd.DataFrame,
    ip_features: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Rule E: Detect high DNS query volume, NXDOMAIN spikes, and long/high-entropy domains."""
    findings: list[dict[str, Any]] = []
    freq_thresh = int(thresholds["dns_high_query_count"])
    len_thresh = int(thresholds["dns_long_domain_len"])

    dns_df = df[(df["protocol"] == "DNS") | (df["dns_query"] != "")].copy()
    if dns_df.empty:
        return findings

    dns_df["clean_domain"] = (
        dns_df["dns_query"]
        .str.replace(r"^(QUERY|RESP):", "", regex=True)
        .str.replace(r"\s*\(.*\)$", "", regex=True)
        .str.strip()
    )
    dns_df["is_nxdomain"] = dns_df["dns_query"].str.contains("NXDOMAIN", case=False, na=False)

    feat_map = {h["source_ip"]: h for h in ip_features}

    for src_ip, grp in dns_df.groupby("source_ip"):
        query_count = int(len(grp))
        nx_count = int(grp["is_nxdomain"].sum())
        valid_domains = grp.loc[grp["clean_domain"] != "", "clean_domain"].tolist()
        if not valid_domains and query_count < freq_thresh:
            continue

        longest_domain = max(valid_domains, key=len) if valid_domains else ""
        max_len = len(longest_domain)
        leftmost_label = longest_domain.split(".")[0] if longest_domain else ""
        label_entropy = _shannon_entropy(leftmost_label)

        high_freq = query_count >= freq_thresh
        high_nx = nx_count >= 10
        long_domain = max_len >= len_thresh
        high_entropy_label = len(leftmost_label) >= 24 and label_entropy >= 3.5

        signals = sum([high_freq, high_nx, long_domain, high_entropy_label])
        if signals >= 2 or (long_domain and max_len >= len_thresh + 15):
            if high_freq and (long_domain or high_nx):
                severity = "High"
                confidence = "High"
            else:
                severity = "Medium"
                confidence = "Medium" if signals >= 2 else "Low"

            dst_dns = ", ".join(sorted(grp["destination_ip"].unique())[:3])
            host = feat_map.get(src_ip, {})

            findings.append(
                {
                    "category": "DNS Anomalies",
                    "source_ip": str(src_ip),
                    "destination_ip": dst_dns or "DNS Resolver",
                    "severity": severity,
                    "confidence": confidence,
                    "observed_behavior": (
                        f"Host {src_ip} generated {query_count} DNS records (NXDOMAIN={nx_count}) "
                        f"with max domain length {max_len} chars (subdomain entropy={label_entropy})."
                    ),
                    "inferred_threat": (
                        "Potential DNS tunneling, encoded payload exfiltration, or Domain Generation Algorithm (DGA) activity."
                    ),
                    "evidence": {
                        "dns_record_count": query_count,
                        "nxdomain_count": nx_count,
                        "max_domain_length": max_len,
                        "sample_suspicious_domain": longest_domain[:100],
                        "subdomain_shannon_entropy": label_entropy,
                        "total_host_packets": int(host.get("packet_count", query_count)),
                    },
                }
            )
    return findings


def detect_threats(
    csv_path: str | Path,
    traffic_summary: Optional[dict[str, Any]] = None,
    features: Optional[dict[str, Any]] = None,
    thresholds: Optional[dict[str, Any]] = None,
    output_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Execute all rule-based threat detectors on extracted packet data and features.
    Saves structured findings JSON to processed/<stem>_threats.json.
    """
    active_thresholds = DEFAULT_THRESHOLDS.copy()
    if thresholds:
        active_thresholds.update(thresholds)

    df = preprocess_packets(csv_path)
    summary = traffic_summary if traffic_summary is not None else analyze_traffic(csv_path)
    feat_data = features if features is not None else extract_features(csv_path)

    target_dir = Path(output_dir) if output_dir else PROCESSED_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(csv_path).stem.replace("_packets", "")
    threats_json_path = target_dir / f"{stem}_threats.json"

    ip_features = feat_data.get("ip_features", [])
    flow_features = feat_data.get("flow_features", [])

    findings: list[dict[str, Any]] = []
    findings.extend(_detect_port_scanning(df, ip_features, active_thresholds))
    findings.extend(_detect_ddos(df, summary, active_thresholds))
    findings.extend(_detect_beaconing(flow_features, active_thresholds))
    findings.extend(_detect_exfiltration(ip_features, flow_features, active_thresholds))
    findings.extend(_detect_dns_anomalies(df, ip_features, active_thresholds))

    # Sort findings from highest severity to lowest
    findings.sort(
        key=lambda f: (SEVERITY_ORDER.get(f["severity"], 0), f.get("confidence") == "High"),
        reverse=True,
    )

    # Assign sequential finding IDs
    for idx, item in enumerate(findings, start=1):
        item["finding_id"] = f"THREAT-{idx:03d}"

    severity_counts = {
        "Critical": sum(1 for f in findings if f["severity"] == "Critical"),
        "High": sum(1 for f in findings if f["severity"] == "High"),
        "Medium": sum(1 for f in findings if f["severity"] == "Medium"),
        "Low": sum(1 for f in findings if f["severity"] == "Low"),
        "Informational": sum(1 for f in findings if f["severity"] == "Informational"),
    }

    if findings:
        overall_risk = findings[0]["severity"]
    else:
        overall_risk = "Informational (No Rule Triggers)"

    result = _to_native(
        {
            "overall_risk_level": overall_risk,
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "findings": findings,
            "thresholds_used": active_thresholds,
            "threats_json_path": str(threats_json_path),
        }
    )

    threats_json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    logger.info(
        "Threat detection complete: %d findings (overall risk: %s) -> %s",
        len(findings),
        overall_risk,
        threats_json_path.name,
    )
    return result
