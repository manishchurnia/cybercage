import platform
import shutil
import subprocess
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from modules.ai_analyzer import generate_ai_insights
from modules.feature_extractor import extract_features
from modules.pcap_parser import extract_packets
from modules.report_generator import generate_security_reports
from modules.threat_detector import detect_threats
from modules.traffic_analyzer import analyze_traffic
from utils.config import (
    AI_ENABLED,
    DEFAULT_THRESHOLDS,
    get_gemini_model,
    MAX_UPLOAD_SIZE_MB,
    is_ai_configured,
)
from utils.file_validator import format_file_size, save_and_validate_upload
from utils.logger import get_logger

logger = get_logger("cybercage.app")

# ---------------------------------------------------------------------------
# Page Configuration
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="CYBERCAGE | AI-Powered PCAP Analysis",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------------------------
for key in (
    "uploaded_pcap_meta",
    "last_upload_token",
    "extraction_meta",
    "traffic_summary",
    "extracted_features",
    "threat_results",
    "ai_insights",
    "generated_reports",
):
    if key not in st.session_state:
        st.session_state[key] = None

if "ai_authorized" not in st.session_state:
    st.session_state["ai_authorized"] = False

if "custom_thresholds" not in st.session_state:
    st.session_state["custom_thresholds"] = DEFAULT_THRESHOLDS.copy()

# ---------------------------------------------------------------------------
# Dark Cybersecurity SOC Styling & Chart Palette
# ---------------------------------------------------------------------------
SOC_PALETTE = ["#00E5FF", "#38BDF8", "#3B82F6", "#6366F1", "#10B981", "#F59E0B", "#EF4444"]
SEVERITY_COLORS = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#F59E0B",
    "Low": "#38BDF8",
    "Informational": "#10B981",
}

st.markdown(
    """
    <style>
        .stApp {
            background-color: #070B14;
            color: #E2E8F0;
        }
        section[data-testid="stSidebar"] {
            background-color: #0B1120;
            border-right: 1px solid #1E293B;
        }
        h1, h2, h3 {
            color: #00E5FF !important;
            font-weight: 700 !important;
            letter-spacing: 0.4px;
        }
        div[data-testid="stMetric"] {
            background-color: #0F172A;
            border: 1px solid #1E293B;
            border-radius: 6px;
            padding: 0.75rem 1rem;
        }
        div[data-testid="stMetricValue"] {
            color: #38BDF8;
        }
        .soc-card {
            background-color: #0F172A;
            border: 1px solid #1E293B;
            border-left: 4px solid #00E5FF;
            border-radius: 6px;
            padding: 1.1rem 1.3rem;
            margin-bottom: 1rem;
        }
        .soc-card h4 {
            color: #38BDF8;
            margin: 0 0 0.4rem 0;
            font-size: 1.05rem;
        }
        .soc-card p {
            color: #CBD5E1;
            margin: 0;
            font-size: 0.92rem;
            line-height: 1.5;
        }
        .pipeline-step {
            background-color: #0F172A;
            border: 1px solid #1E3A8A;
            border-radius: 6px;
            padding: 0.8rem;
            text-align: center;
            color: #E2E8F0;
            font-size: 0.88rem;
        }
        .pipeline-step strong {
            color: #00E5FF;
            display: block;
            margin-bottom: 0.25rem;
        }
        .status-ok {
            color: #10B981;
            font-weight: 600;
        }
        .status-warn {
            color: #F59E0B;
            font-weight: 600;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


def style_plotly_fig(fig: go.Figure, title: str = "", height: int = 360) -> go.Figure:
    """Apply consistent dark SOC styling to any Plotly figure."""
    fig.update_layout(
        title=dict(text=title, font=dict(color="#00E5FF", size=15)),
        height=height,
        paper_bgcolor="rgba(15, 23, 42, 0.85)",
        plot_bgcolor="#0B1120",
        font=dict(color="#E2E8F0", size=12),
        margin=dict(l=35, r=20, t=48, b=35),
        legend=dict(
            bgcolor="rgba(11, 17, 32, 0.7)",
            bordercolor="#1E293B",
            borderwidth=1,
        ),
        xaxis=dict(gridcolor="#1E293B", zerolinecolor="#1E293B"),
        yaxis=dict(gridcolor="#1E293B", zerolinecolor="#1E293B"),
    )
    return fig


@st.cache_data(ttl=60)
def get_system_diagnostics() -> dict:
    """Check availability of core CLI tools and runtime environment."""
    tshark_path = shutil.which("tshark")
    capinfos_path = shutil.which("capinfos")
    tshark_version = "Not Found"

    if tshark_path:
        try:
            result = subprocess.run(
                [tshark_path, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            first_line = result.stdout.splitlines()[0] if result.stdout else "Available"
            tshark_version = first_line.replace("TShark (Wireshark) ", "").rstrip(".")
        except Exception as exc:
            logger.warning("Failed to query TShark version: %s", exc)
            tshark_version = "Error"

    return {
        "os": f"{platform.system()} ({platform.machine()})",
        "python": platform.python_version(),
        "tshark": tshark_version,
        "capinfos": "Ready" if capinfos_path else "Missing",
        "ai_ready": is_ai_configured(),
    }


# ---------------------------------------------------------------------------
# Sidebar Navigation & Controls
# ---------------------------------------------------------------------------
NAV_ITEMS = [
    "HOME",
    "UPLOAD PCAP",
    "TRAFFIC OVERVIEW",
    "NETWORK ANALYSIS",
    "THREAT DETECTION",
    "AI INSIGHTS",
    "REPORTS",
]

with st.sidebar:
    st.markdown("## 🛡️ CYBERCAGE")
    st.caption("AI-Powered PCAP Analysis & Network Threat Detection")
    st.divider()

    selected_page = st.radio(
        "SOC WORKSPACE",
        options=NAV_ITEMS,
        index=0,
    )

    st.divider()
    active_meta = st.session_state.get("uploaded_pcap_meta")
    ext_meta = st.session_state.get("extraction_meta")
    threat_res = st.session_state.get("threat_results")
    st.markdown("**ACTIVE CAPTURE**")
    if active_meta:
        st.markdown(
            f"- File: <span class='status-ok'>{active_meta['original_filename']}</span>",
            unsafe_allow_html=True,
        )
        st.caption(
            f"{active_meta['packet_count']:,} packets • {active_meta['size_human']}"
        )
        if ext_meta:
            st.markdown(
                f"- Status: <span class='status-ok'>Analyzed ({ext_meta['packet_count']:,} rows)</span>",
                unsafe_allow_html=True,
            )
        if threat_res:
            st.markdown(
                f"- Risk: <span class='status-warn'>{threat_res['overall_risk_level']} ({threat_res['total_findings']})</span>",
                unsafe_allow_html=True,
            )
    else:
        st.caption("No PCAP loaded yet.")

    with st.expander("⚙️ Detection Thresholds", expanded=False):
        t_cfg = st.session_state["custom_thresholds"]
        t_cfg["port_scan_unique_ports"] = st.number_input(
            "Port Scan Min Ports", min_value=3, max_value=500, value=int(t_cfg["port_scan_unique_ports"])
        )
        t_cfg["ddos_packets_per_sec"] = st.number_input(
            "DDoS Min Packets/Sec", min_value=20, max_value=100000, value=int(t_cfg["ddos_packets_per_sec"])
        )
        t_cfg["beaconing_min_connections"] = st.number_input(
            "Beaconing Min Sessions", min_value=3, max_value=100, value=int(t_cfg["beaconing_min_connections"])
        )
        t_cfg["dns_long_domain_len"] = st.number_input(
            "DNS Long Domain Chars", min_value=25, max_value=250, value=int(t_cfg["dns_long_domain_len"])
        )

    st.divider()
    diag = get_system_diagnostics()
    st.markdown("**ENGINE STATUS**")
    st.markdown(
        f"- Python: <span class='status-ok'>{diag['python']}</span>",
        unsafe_allow_html=True,
    )
    tshark_cls = "status-ok" if diag["tshark"] not in ("Not Found", "Error") else "status-warn"
    st.markdown(
        f"- TShark: <span class='{tshark_cls}'>{diag['tshark']}</span>",
        unsafe_allow_html=True,
    )
    live_ai = is_ai_configured()
    ai_label = f"Configured ({get_gemini_model()})" if live_ai else "Offline / .env Key Optional"
    ai_cls = "status-ok" if live_ai else "status-warn"
    st.markdown(
        f"- Gemini AI: <span class='{ai_cls}'>{ai_label}</span>",
        unsafe_allow_html=True,
    )
    st.caption(f"Max Upload Limit: {MAX_UPLOAD_SIZE_MB} MB")

# ---------------------------------------------------------------------------
# Main Header
# ---------------------------------------------------------------------------
st.title("CYBERCAGE")
st.caption("AI-Powered PCAP Analysis & Network Threat Detection System")
st.divider()

# ---------------------------------------------------------------------------
# Section Routing
# ---------------------------------------------------------------------------
if selected_page == "HOME":
    st.subheader("System Overview")
    st.markdown(
        """
        <div class="soc-card">
            <h4>Mission & Architecture</h4>
            <p>
                CyberCage transforms raw network packet captures (<code>.pcap</code> / <code>.pcapng</code>)
                into structured forensic intelligence. Deterministic extraction and rule-based heuristics
                isolate anomalous behaviors first, while modular LLM analysis translates statistical
                evidence into prioritized SOC analyst insights.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader("Analysis Workflow")
    cols = st.columns(6)
    steps = [
        ("1. INGEST", "Validate PCAP header & size"),
        ("2. EXTRACT", "Stream fields via TShark/Scapy"),
        ("3. PROFILE", "Compute traffic & flow metrics"),
        ("4. DETECT", "Score scans, DDoS, beacons & DNS"),
        ("5. EXPLAIN", "Contextualize via Gemini SOC AI"),
        ("6. REPORT", "Export JSON, CSV & PDF briefs"),
    ]
    for col, (title, desc) in zip(cols, steps):
        with col:
            st.markdown(
                f"<div class='pipeline-step'><strong>{title}</strong>{desc}</div>",
                unsafe_allow_html=True,
            )

    st.markdown("")
    st.subheader("Environment Diagnostics")
    d1, d2, d3, d4 = st.columns(4)
    d1.metric("Host Platform", diag["os"])
    d2.metric("Python Runtime", diag["python"])
    d3.metric("TShark Engine", diag["tshark"])
    d4.metric("capinfos Validator", diag["capinfos"])

elif selected_page == "UPLOAD PCAP":
    st.subheader("PCAP / PCAPNG Ingestion & Packet Extraction")
    st.markdown(
        f"""
        <div class="soc-card">
            <h4>Upload Guidelines & Security Checks</h4>
            <p>
                Accepted formats: <code>.pcap</code>, <code>.pcapng</code> •
                Maximum file size: <strong>{MAX_UPLOAD_SIZE_MB} MB</strong> •
                All files undergo filename sanitization, magic-byte header inspection, and
                <code>capinfos</code> structural verification before streaming extraction.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    uploaded_file = st.file_uploader(
        "Select a network capture file (.pcap or .pcapng)",
        type=["pcap", "pcapng"],
        help=f"Maximum allowed file size is {MAX_UPLOAD_SIZE_MB} MB.",
    )

    if uploaded_file is not None:
        st.caption(
            f"Selected file: **{uploaded_file.name}** ({format_file_size(uploaded_file.size)})"
        )
        upload_token = f"{uploaded_file.name}:{uploaded_file.size}"

        if st.session_state["last_upload_token"] != upload_token:
            with st.spinner("Validating capture signature and packet structure..."):
                is_valid, message, metadata = save_and_validate_upload(uploaded_file)

            st.session_state["last_upload_token"] = upload_token
            for k in (
                "extraction_meta",
                "traffic_summary",
                "extracted_features",
                "threat_results",
                "ai_insights",
                "generated_reports",
            ):
                st.session_state[k] = None

            if is_valid:
                st.session_state["uploaded_pcap_meta"] = metadata
                st.success(f"Validation Passed: {message}")
            else:
                st.session_state["uploaded_pcap_meta"] = None
                st.error(f"Validation Failed: {message}")

    active_meta = st.session_state.get("uploaded_pcap_meta")
    if active_meta:
        st.markdown("### Verified Capture Metadata")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Original File", active_meta["original_filename"])
        m2.metric("File Size", active_meta["size_human"])
        m3.metric("Packet Count", f"{active_meta['packet_count']:,}")
        m4.metric("Duration", active_meta["duration"])

        st.markdown(
            f"""
            <div class="soc-card">
                <h4>Forensic Storage Details</h4>
                <p>
                    <strong>Sanitized Filename:</strong> <code>{active_meta['saved_filename']}</code><br>
                    <strong>Binary Header:</strong> {active_meta['header_format']}<br>
                    <strong>Encapsulation:</strong> {active_meta['encapsulation']}
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("🚀 Analyze Capture", type="primary"):
            logger.info("User triggered analysis pipeline for %s", active_meta["saved_filename"])
            with st.spinner("Extracting packets, engineering features, and running threat detection..."):
                try:
                    ext_result = extract_packets(active_meta["file_path"])
                    traffic_summary = analyze_traffic(ext_result["csv_path"])
                    features = extract_features(ext_result["csv_path"])
                    threats = detect_threats(
                        ext_result["csv_path"],
                        traffic_summary=traffic_summary,
                        features=features,
                        thresholds=st.session_state["custom_thresholds"],
                    )

                    st.session_state["extraction_meta"] = ext_result
                    st.session_state["traffic_summary"] = traffic_summary
                    st.session_state["extracted_features"] = features
                    st.session_state["threat_results"] = threats
                    st.session_state["ai_insights"] = None
                    st.success(
                        f"Analysis complete: {ext_result['packet_count']:,} packets processed, "
                        f"{threats['total_findings']} threat indicator(s) flagged."
                    )
                except Exception as exc:
                    logger.error("Capture analysis failed: %s", exc)
                    st.error(f"Analysis pipeline error: {exc}")

        ext_meta = st.session_state.get("extraction_meta")
        if ext_meta:
            st.markdown("### Extracted Structured Packet Preview")
            e1, e2, e3 = st.columns(3)
            e1.metric("Extracted Packets", f"{ext_meta['packet_count']:,}")
            e2.metric("Malformed Packets", f"{ext_meta['malformed_count']:,}")
            e3.metric("Parser Engine", ext_meta["engine"])

            preview_df = pd.read_csv(ext_meta["csv_path"], nrows=25)
            st.dataframe(preview_df, use_container_width=True)

elif selected_page == "TRAFFIC OVERVIEW":
    st.subheader("Traffic Overview & Protocol Breakdown")
    summary = st.session_state.get("traffic_summary")
    if not summary:
        st.warning("No analyzed capture in session. Upload and analyze a PCAP in **UPLOAD PCAP** first.")
    else:
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Total Packets", f"{summary['total_packets']:,}")
        c2.metric("Total Bytes", format_file_size(summary["total_bytes"]))
        c3.metric("Unique Source IPs", f"{summary['unique_source_ips']:,}")
        c4.metric("Unique Dest IPs", f"{summary['unique_destination_ips']:,}")
        c5.metric("Unique Dest Ports", f"{summary['unique_destination_ports']:,}")

        st.markdown("")
        col_left, col_right = st.columns(2)

        with col_left:
            if summary["protocol_distribution"]:
                proto_df = pd.DataFrame(summary["protocol_distribution"])
                fig_proto = px.pie(
                    proto_df,
                    names="protocol",
                    values="packet_count",
                    hole=0.48,
                    color_discrete_sequence=SOC_PALETTE,
                )
                fig_proto.update_traces(textposition="inside", textinfo="percent+label")
                st.plotly_chart(
                    style_plotly_fig(fig_proto, "Protocol Share by Packet Count", height=360),
                    use_container_width=True,
                )
                st.dataframe(proto_df, use_container_width=True)

        with col_right:
            if summary["top_source_ips"]:
                src_df = pd.DataFrame(summary["top_source_ips"]).sort_values("packet_count", ascending=True)
                fig_src = px.bar(
                    src_df,
                    x="packet_count",
                    y="source_ip",
                    orientation="h",
                    color="src_ip_scope",
                    color_discrete_map={"internal": "#00E5FF", "external": "#F59E0B"},
                    labels={"packet_count": "Packets Sent", "source_ip": "Source IP", "src_ip_scope": "Scope"},
                )
                st.plotly_chart(
                    style_plotly_fig(fig_src, "Top Source IPs by Packet Volume", height=360),
                    use_container_width=True,
                )
                st.dataframe(
                    pd.DataFrame(summary["top_source_ips"]),
                    use_container_width=True,
                )

        if summary["top_destination_ports"]:
            st.markdown("### Top Destination Ports")
            ports_df = pd.DataFrame(summary["top_destination_ports"])
            ports_df["port_label"] = (
                ports_df["destination_port"].astype(str)
                + "/"
                + ports_df["transport_protocol"]
                + " ("
                + ports_df["service"]
                + ")"
            )
            fig_ports = px.bar(
                ports_df,
                x="port_label",
                y="packet_count",
                color="unique_sources",
                color_continuous_scale=["#1E3A8A", "#00E5FF"],
                labels={"port_label": "Port / Service", "packet_count": "Packets", "unique_sources": "Unique Sources"},
            )
            st.plotly_chart(
                style_plotly_fig(fig_ports, "Most Targeted Destination Ports", height=340),
                use_container_width=True,
            )
            st.dataframe(ports_df.drop(columns=["port_label"]), use_container_width=True)

elif selected_page == "NETWORK ANALYSIS":
    st.subheader("Deep Network & Behavioral Feature Analysis")
    summary = st.session_state.get("traffic_summary")
    features = st.session_state.get("extracted_features")
    if not summary or not features:
        st.warning("No analyzed capture in session. Upload and analyze a PCAP in **UPLOAD PCAP** first.")
    else:
        t1, t2, t3, t4 = st.columns(4)
        t1.metric("Distinct Flows", f"{summary['connection_stats']['unique_flow_tuples']:,}")
        t2.metric("Capture Duration", f"{summary['capture_duration_sec']} s")
        t3.metric("TCP SYN / RST", f"{summary['tcp_stats']['syn_packets']} / {summary['tcp_stats']['rst_packets']}")
        t4.metric("DNS Queries / NXDOMAIN", f"{summary['dns_stats']['query_count']} / {summary['dns_stats']['nxdomain_count']}")

        # Time-based packet frequency and byte volume graphs
        if summary.get("time_series"):
            ts_df = pd.DataFrame(summary["time_series"])
            g1, g2 = st.columns(2)
            with g1:
                fig_pps = px.area(
                    ts_df,
                    x="time_bucket_sec",
                    y="packets_per_sec",
                    markers=True,
                    color_discrete_sequence=["#00E5FF"],
                    labels={"time_bucket_sec": "Elapsed Time (s)", "packets_per_sec": "Packets / Sec"},
                )
                st.plotly_chart(
                    style_plotly_fig(fig_pps, "Packet Frequency Over Time (PPS)", height=330),
                    use_container_width=True,
                )
            with g2:
                fig_bytes = px.bar(
                    ts_df,
                    x="time_bucket_sec",
                    y="total_bytes",
                    color_discrete_sequence=["#3B82F6"],
                    labels={"time_bucket_sec": "Elapsed Time (s)", "total_bytes": "Traffic Volume (Bytes)"},
                )
                st.plotly_chart(
                    style_plotly_fig(fig_bytes, "Traffic Volume Over Time (Bytes)", height=330),
                    use_container_width=True,
                )

        # Inbound vs Outbound Volume per IP & TCP Flag Breakdown
        v1, v2 = st.columns(2)
        with v1:
            if summary.get("ip_traffic_volume"):
                vol_df = pd.DataFrame(summary["ip_traffic_volume"]).head(10)
                fig_vol = go.Figure(
                    data=[
                        go.Bar(
                            name="Outbound Bytes",
                            x=vol_df["ip_address"],
                            y=vol_df["outbound_bytes"],
                            marker_color="#00E5FF",
                        ),
                        go.Bar(
                            name="Inbound Bytes",
                            x=vol_df["ip_address"],
                            y=vol_df["inbound_bytes"],
                            marker_color="#3B82F6",
                        ),
                    ]
                )
                fig_vol.update_layout(barmode="group")
                st.plotly_chart(
                    style_plotly_fig(fig_vol, "Inbound vs. Outbound Bytes per IP (Top 10)", height=340),
                    use_container_width=True,
                )

        with v2:
            tcp_stats = summary.get("tcp_stats", {})
            flag_df = pd.DataFrame(
                [
                    {"Flag": "SYN (Unanswered/Init)", "Count": tcp_stats.get("syn_packets", 0)},
                    {"Flag": "SYN-ACK (Handshake)", "Count": tcp_stats.get("syn_ack_packets", 0)},
                    {"Flag": "RST (Reset/Rejected)", "Count": tcp_stats.get("rst_packets", 0)},
                    {"Flag": "FIN (Close)", "Count": tcp_stats.get("fin_packets", 0)},
                ]
            )
            fig_flags = px.bar(
                flag_df,
                x="Flag",
                y="Count",
                color="Flag",
                color_discrete_sequence=["#F59E0B", "#10B981", "#EF4444", "#38BDF8"],
            )
            fig_flags.update_layout(showlegend=False)
            st.plotly_chart(
                style_plotly_fig(fig_flags, "TCP Control Flag Distribution", height=340),
                use_container_width=True,
            )

        st.markdown("### Host Behavioral Feature Matrix (`ip_features`)")
        if features["ip_features"]:
            host_df = pd.DataFrame(features["ip_features"])
            scope_filter = st.multiselect(
                "Filter Host Scope",
                options=sorted(host_df["ip_scope"].unique().tolist()),
                default=sorted(host_df["ip_scope"].unique().tolist()),
            )
            st.dataframe(host_df[host_df["ip_scope"].isin(scope_filter)], use_container_width=True)

        st.markdown("### Flow & Inter-Arrival Timing Matrix (`flow_features`)")
        if features["flow_features"]:
            st.dataframe(pd.DataFrame(features["flow_features"]), use_container_width=True)

elif selected_page == "THREAT DETECTION":
    st.subheader("Rule-Based Threat Detection Engine")
    threat_res = st.session_state.get("threat_results")
    if not threat_res:
        st.warning("No threat scan available yet. Upload and analyze a PCAP in **UPLOAD PCAP** first.")
    else:
        counts = threat_res["severity_counts"]
        s1, s2, s3, s4, s5 = st.columns(5)
        s1.metric("Overall Risk", threat_res["overall_risk_level"])
        s2.metric("Critical", counts["Critical"])
        s3.metric("High", counts["High"])
        s4.metric("Medium", counts["Medium"])
        s5.metric("Low / Info", counts["Low"] + counts["Informational"])

        findings = threat_res.get("findings", [])
        if not findings:
            st.success("No rule-based threat indicators exceeded configured thresholds in this capture.")
        else:
            sev_df = pd.DataFrame(
                [{"Severity": k, "Findings": v} for k, v in counts.items() if v > 0]
            )
            fig_sev = px.bar(
                sev_df,
                x="Severity",
                y="Findings",
                color="Severity",
                color_discrete_map=SEVERITY_COLORS,
            )
            fig_sev.update_layout(showlegend=False)
            st.plotly_chart(
                style_plotly_fig(fig_sev, "Detected Threat Indicators by Severity", height=280),
                use_container_width=True,
            )

            sev_options = sorted({f["severity"] for f in findings})
            selected_sevs = st.multiselect(
                "Filter Findings by Severity",
                options=sev_options,
                default=sev_options,
            )
            filtered_findings = [f for f in findings if f["severity"] in selected_sevs]

            st.markdown("### Detected Threat Indicators")
            summary_rows = [
                {
                    "ID": f["finding_id"],
                    "Category": f["category"],
                    "Severity": f["severity"],
                    "Confidence": f["confidence"],
                    "Source IP": f["source_ip"],
                    "Destination IP": f["destination_ip"],
                    "Observed Behavior": f["observed_behavior"],
                }
                for f in filtered_findings
            ]
            st.dataframe(pd.DataFrame(summary_rows), use_container_width=True)

            st.markdown("### Forensic Evidence & Hypothesis Breakdown")
            for f in filtered_findings:
                title = f"[{f['severity'].upper()}] {f['finding_id']} — {f['category']} ({f['source_ip']} → {f['destination_ip']})"
                with st.expander(title, expanded=True):
                    st.markdown(f"**Confidence / Evidence Strength:** `{f['confidence']}`")
                    st.markdown(f"**Observed Behavior (Fact):** {f['observed_behavior']}")
                    st.markdown(f"**Inferred Threat (Hypothesis):** {f['inferred_threat']}")
                    st.json(f["evidence"])

elif selected_page == "AI INSIGHTS":
    st.subheader("AI Security Analyst Insights")
    summary = st.session_state.get("traffic_summary")
    threat_res = st.session_state.get("threat_results")
    features = st.session_state.get("extracted_features")
    active_meta = st.session_state.get("uploaded_pcap_meta")

    if not summary or not threat_res:
        st.warning("No analyzed capture in session. Upload and analyze a PCAP in **UPLOAD PCAP** first.")
    else:
        st.markdown(
            """
            <div class="soc-card">
                <h4>Privacy-First AI Telemetry Controls</h4>
                <p>
                    CyberCage <strong>never</strong> uploads raw PCAP binaries to external LLMs.
                    Only compact, aggregated traffic statistics and rule-based detection evidence
                    are sent when you explicitly authorize cloud AI analysis. You can also run
                    deterministic <strong>Local-Only Offline Analysis</strong> at any time.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        col_ctrl1, col_ctrl2 = st.columns(2)
        with col_ctrl1:
            enable_cloud_ai = st.toggle(
                "Enable Cloud Gemini AI Analysis",
                value=AI_ENABLED,
                help="Turn off to force completely offline local SOC analysis.",
            )
            user_authorized = st.checkbox(
                "I authorize sending summarized statistics & detection evidence to Gemini API.",
                key="ai_authorized",
                disabled=not enable_cloud_ai,
            )
        with col_ctrl2:
            selected_model = st.selectbox(
                "Gemini Model",
                options=["gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-3-flash-preview"],
                index=0,
                disabled=not enable_cloud_ai,
            )
            session_api_key = st.text_input(
                "Optional Session Gemini API Key (overrides .env in memory only)",
                type="password",
                disabled=not enable_cloud_ai,
                help="Leave blank to use GEMINI_API_KEY from your .env file.",
            )

        if st.button("🧠 Generate Security Insights", type="primary"):
            stem = Path(active_meta["saved_filename"]).stem if active_meta else "capture"
            with st.spinner("Generating prioritized SOC analyst briefing..."):
                insights = generate_ai_insights(
                    traffic_summary=summary,
                    threat_results=threat_res,
                    features=features,
                    enable_ai=enable_cloud_ai,
                    user_authorized=user_authorized,
                    api_key_override=session_api_key if session_api_key else None,
                    model_name=selected_model,
                    stem=stem,
                )
                st.session_state["ai_insights"] = insights

        ai_res = st.session_state.get("ai_insights")
        if ai_res:
            m1, m2, m3 = st.columns(3)
            m1.metric("Analysis Engine", ai_res["analysis_mode"])
            m2.metric("Telemetry Payload", f"{ai_res['payload_char_size']:,} chars")
            m3.metric("Generated At", ai_res["generated_at_utc"])
            st.info(ai_res["status_note"])
            st.markdown(ai_res["analysis_markdown"])

elif selected_page == "REPORTS":
    st.subheader("Security Report Export & Executive Summary")
    summary = st.session_state.get("traffic_summary")
    threat_res = st.session_state.get("threat_results")
    active_meta = st.session_state.get("uploaded_pcap_meta")
    features = st.session_state.get("extracted_features")
    ai_res = st.session_state.get("ai_insights")

    if not summary or not threat_res or not active_meta:
        st.warning("No analyzed capture in session. Upload and analyze a PCAP in **UPLOAD PCAP** first.")
    else:
        st.markdown(
            """
            <div class="soc-card">
                <h4>Forensic Reporting Suite</h4>
                <p>
                    Compile capture metadata, traffic metrics, rule-based threat evidence, Gemini AI
                    analyst explanations, and recommended investigation steps into downloadable
                    <strong>JSON</strong>, <strong>CSV</strong>, and <strong>PDF</strong> deliverables.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Generate Security Reports (JSON / CSV / PDF)", type="primary"):
            with st.spinner("Compiling JSON, CSV, and PDF forensic reports..."):
                rep_bundle = generate_security_reports(
                    pcap_meta=active_meta,
                    traffic_summary=summary,
                    threat_results=threat_res,
                    ai_insights=ai_res,
                    features=features,
                )
                st.session_state["generated_reports"] = rep_bundle
                st.success("All three security report formats generated and saved to reports/.")

        rep_bundle = st.session_state.get("generated_reports")
        if rep_bundle:
            json_file = Path(rep_bundle["json_path"])
            csv_file = Path(rep_bundle["csv_path"])
            pdf_file = Path(rep_bundle["pdf_path"])

            d1, d2, d3 = st.columns(3)
            with d1:
                st.download_button(
                    label="Download JSON Report",
                    data=json_file.read_bytes(),
                    file_name=json_file.name,
                    mime="application/json",
                    use_container_width=True,
                )
            with d2:
                st.download_button(
                    label="Download CSV Report",
                    data=csv_file.read_bytes(),
                    file_name=csv_file.name,
                    mime="text/csv",
                    use_container_width=True,
                )
            with d3:
                st.download_button(
                    label="Download PDF Report",
                    data=pdf_file.read_bytes(),
                    file_name=pdf_file.name,
                    mime="application/pdf",
                    use_container_width=True,
                )

            st.divider()
            st.markdown(rep_bundle["executive_summary_md"])

logger.info("Rendered CyberCage dashboard section: %s", selected_page)
