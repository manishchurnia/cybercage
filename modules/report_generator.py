import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fpdf import FPDF

from modules.ai_analyzer import LocalSOCAnalyzer, build_compact_payload
from utils.config import REPORTS_DIR
from utils.file_validator import format_file_size
from utils.logger import get_logger

logger = get_logger("cybercage.reporter")

PROJECT_FULL_NAME = "CyberCage - AI-Powered PCAP Analysis & Network Threat Detection System"

DEFAULT_INVESTIGATION_STEPS = [
    "Correlate flagged internal source IP addresses with endpoint EDR, process creation logs, and active user sessions.",
    "Verify external destination IP addresses and suspicious DNS domains against threat intelligence and passive DNS history.",
    "Inspect full packet payloads for flagged flows in Wireshark or TShark before applying permanent firewall blocks.",
    "Isolate confirmed compromised internal hosts and block verified Command-and-Control (C2) indicators at the perimeter.",
    "Preserve the original PCAP hash, extracted CSV/JSON artifacts, and this report for incident chain-of-custody.",
]


def _pdf_safe_text(text: Any, wrap_long_tokens: int = 60) -> str:
    """Sanitize text for Latin-1 PDF fonts and wrap long continuous strings."""
    if text is None:
        return ""
    s = str(text)
    replacements = {
        "\u2192": "->",
        "\u2190": "<-",
        "\u2022": "-",
        "\u2014": "--",
        "\u2013": "-",
        "\u201c": '"',
        "\u201d": '"',
        "\u2019": "'",
        "\u2018": "'",
        "\u2026": "...",
    }
    for bad, good in replacements.items():
        s = s.replace(bad, good)

    s = re.sub(r"^#{1,6}\s*", "", s, flags=re.MULTILINE)
    s = s.replace("**", "").replace("`", "")

    wrapped_tokens: list[str] = []
    for tok in s.split(" "):
        if len(tok) > wrap_long_tokens:
            chunks = [tok[i : i + wrap_long_tokens] for i in range(0, len(tok), wrap_long_tokens)]
            wrapped_tokens.append(" ".join(chunks))
        else:
            wrapped_tokens.append(tok)
    s = " ".join(wrapped_tokens)

    return s.encode("latin-1", errors="replace").decode("latin-1")


class CyberCagePDF(FPDF):
    """Custom dark-navy SOC forensic PDF report layout."""

    def __init__(self, pcap_filename: str, generated_at: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.pcap_filename = _pdf_safe_text(pcap_filename, 45)
        self.generated_at = _pdf_safe_text(generated_at, 45)
        self.set_auto_page_break(auto=True, margin=16)
        self.set_margins(left=14, top=14, right=14)

    def header(self) -> None:
        self.set_fill_color(11, 17, 32)
        self.rect(0, 0, 210, 22, style="F")
        self.set_xy(14, 5)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(0, 229, 255)
        self.cell(0, 6, "CYBERCAGE SECURITY ANALYSIS REPORT", new_x="LMARGIN", new_y="NEXT")
        self.set_x(14)
        self.set_font("Helvetica", "", 8.5)
        self.set_text_color(203, 213, 225)
        self.cell(
            0,
            5,
            f"Capture: {self.pcap_filename}   |   Generated: {self.generated_at}",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_y(26)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            8,
            f"CyberCage Network Forensics & Threat Intelligence  |  Page {self.page_no()}/{{nb}}",
            align="C",
        )

    def section_heading(self, title: str) -> None:
        self.ln(3)
        self.set_x(self.l_margin)
        self.set_fill_color(15, 23, 42)
        self.set_text_color(0, 229, 255)
        self.set_font("Helvetica", "B", 10.5)
        self.cell(0, 7.5, f"  {_pdf_safe_text(title)}", fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(2)
        self.set_text_color(30, 41, 59)

    def body_text(self, text: str, bold_prefix: str = "") -> None:
        self.set_x(self.l_margin)
        self.set_text_color(30, 41, 59)
        if bold_prefix:
            self.set_font("Helvetica", "B", 9.5)
            self.write(5, _pdf_safe_text(bold_prefix))
        self.set_font("Helvetica", "", 9.5)
        self.multi_cell(0, 5, _pdf_safe_text(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(1)


def build_executive_summary(report_data: dict[str, Any]) -> str:
    """Build a concise Markdown executive summary for dashboard display and exports."""
    overview = report_data["traffic_overview"]
    threats = report_data["threat_summary"]
    findings = report_data["threat_findings"]

    lines = [
        f"### Executive Summary - `{report_data['pcap_filename']}`",
        f"- **Project:** {report_data['project_name']}",
        f"- **Analysis Timestamp:** {report_data['analysis_timestamp_utc']}",
        f"- **Overall Risk Posture:** **{threats['overall_risk_level']}** ({threats['total_findings']} finding(s) detected)",
        f"- **Traffic Volume:** {overview['total_packets']:,} packets ({overview['total_bytes_human']}) over {overview['capture_duration_sec']}s",
        f"- **Network Footprint:** {overview['unique_source_ips']} unique source IPs, {overview['unique_destination_ips']} unique destination IPs, {overview['unique_destination_ports']} unique destination ports",
    ]

    if findings:
        lines.append("\n#### Key Threat Findings")
        for f in findings:
            lines.append(
                f"- **[{f['severity'].upper()}] {f['finding_id']} - {f['category']}** "
                f"(`{f['source_ip']}` -> `{f['destination_ip']}`, Confidence: {f['confidence']}): {f['observed_behavior']}"
            )
    else:
        lines.append("\n#### Key Threat Findings")
        lines.append("- No rule-based threat indicators exceeded configured thresholds in this capture.")

    return "\n".join(lines)


def _write_csv_report(csv_path: Path, report_data: dict[str, Any]) -> None:
    """Export findings and summary metadata to a clean CSV report."""
    fieldnames = [
        "project_name",
        "pcap_filename",
        "analysis_timestamp_utc",
        "total_packets",
        "total_bytes",
        "overall_risk_level",
        "finding_id",
        "category",
        "severity",
        "confidence",
        "source_ip",
        "destination_ip",
        "observed_behavior",
        "inferred_threat",
        "evidence_json",
    ]

    findings = report_data.get("threat_findings", [])
    overview = report_data["traffic_overview"]
    risk = report_data["threat_summary"]["overall_risk_level"]

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        if not findings:
            writer.writerow(
                {
                    "project_name": report_data["project_name"],
                    "pcap_filename": report_data["pcap_filename"],
                    "analysis_timestamp_utc": report_data["analysis_timestamp_utc"],
                    "total_packets": overview["total_packets"],
                    "total_bytes": overview["total_bytes"],
                    "overall_risk_level": risk,
                    "finding_id": "NONE",
                    "category": "Baseline Traffic",
                    "severity": "Informational",
                    "confidence": "High",
                    "source_ip": "N/A",
                    "destination_ip": "N/A",
                    "observed_behavior": "No automated threat rules triggered above configured thresholds.",
                    "inferred_threat": "No immediate threat inferred from rule-based heuristics.",
                    "evidence_json": "{}",
                }
            )
        else:
            for item in findings:
                writer.writerow(
                    {
                        "project_name": report_data["project_name"],
                        "pcap_filename": report_data["pcap_filename"],
                        "analysis_timestamp_utc": report_data["analysis_timestamp_utc"],
                        "total_packets": overview["total_packets"],
                        "total_bytes": overview["total_bytes"],
                        "overall_risk_level": risk,
                        "finding_id": item.get("finding_id", ""),
                        "category": item.get("category", ""),
                        "severity": item.get("severity", ""),
                        "confidence": item.get("confidence", ""),
                        "source_ip": item.get("source_ip", ""),
                        "destination_ip": item.get("destination_ip", ""),
                        "observed_behavior": item.get("observed_behavior", ""),
                        "inferred_threat": item.get("inferred_threat", ""),
                        "evidence_json": json.dumps(item.get("evidence", {})),
                    }
                )


def _write_pdf_report(pdf_path: Path, report_data: dict[str, Any]) -> None:
    """Render a multi-section forensic PDF security report."""
    overview = report_data["traffic_overview"]
    threats = report_data["threat_summary"]
    findings = report_data["threat_findings"]
    ai_block = report_data["ai_explanations"]

    pdf = CyberCagePDF(
        pcap_filename=report_data["pcap_filename"],
        generated_at=report_data["analysis_timestamp_utc"],
    )
    pdf.alias_nb_pages()
    pdf.add_page()

    pdf.section_heading("1. CASE & CAPTURE METADATA")
    pdf.body_text(report_data["project_name"], bold_prefix="Project: ")
    pdf.body_text(report_data["pcap_filename"], bold_prefix="PCAP Filename: ")
    pdf.body_text(report_data["analysis_timestamp_utc"], bold_prefix="Analysis Timestamp: ")
    pdf.body_text(
        f"{overview['total_packets']:,} packets  |  {overview['total_bytes']:,} bytes ({overview['total_bytes_human']})  |  Duration: {overview['capture_duration_sec']}s",
        bold_prefix="Capture Volume: ",
    )
    pdf.body_text(
        f"{threats['overall_risk_level']} ({threats['total_findings']} threat indicator(s) flagged)",
        bold_prefix="Overall Risk Level: ",
    )

    pdf.section_heading("2. TRAFFIC OVERVIEW & PROTOCOL DISTRIBUTION")
    pdf.body_text(
        f"Unique Source IPs: {overview['unique_source_ips']}   |   "
        f"Unique Destination IPs: {overview['unique_destination_ips']}   |   "
        f"Unique Destination Ports: {overview['unique_destination_ports']}   |   "
        f"External IPs: {overview['external_ip_count']}"
    )

    protos = overview.get("protocol_distribution", [])
    if protos:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_fill_color(226, 232, 240)
        pdf.cell(45, 6.5, "Protocol", border=1, fill=True)
        pdf.cell(40, 6.5, "Packet Count", border=1, fill=True)
        pdf.cell(45, 6.5, "Total Bytes", border=1, fill=True)
        pdf.cell(52, 6.5, "Traffic Share (%)", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")

        pdf.set_font("Helvetica", "", 9)
        for p in protos[:10]:
            pdf.set_x(pdf.l_margin)
            pdf.cell(45, 6, _pdf_safe_text(p.get("protocol", "")), border=1)
            pdf.cell(40, 6, f"{int(p.get('packet_count', 0)):,}", border=1)
            pdf.cell(45, 6, f"{int(p.get('total_bytes', 0)):,}", border=1)
            pdf.cell(52, 6, f"{p.get('percentage', 0)}%", border=1, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)

    pdf.section_heading("3. IMPORTANT SOURCE & DESTINATION IPS")
    top_srcs = report_data.get("important_source_ips", [])
    if top_srcs:
        pdf.body_text("Top Active Source IPs:")
        for s in top_srcs[:6]:
            pdf.body_text(
                f"- {s.get('source_ip')} ({s.get('src_ip_scope', 'unknown')}): "
                f"{int(s.get('packet_count', 0)):,} pkts, {int(s.get('total_bytes', 0)):,} bytes, "
                f"{s.get('unique_destinations', 0)} dst IPs, {s.get('unique_dst_ports', 0)} dst ports"
            )

    top_dsts = report_data.get("important_destination_ips", [])
    if top_dsts:
        pdf.body_text("Top Targeted Destination IPs:")
        for d in top_dsts[:6]:
            pdf.body_text(
                f"- {d.get('destination_ip')} ({d.get('dst_ip_scope', 'unknown')}): "
                f"{int(d.get('packet_count', 0)):,} pkts, {int(d.get('total_bytes', 0)):,} bytes, "
                f"{d.get('unique_sources', 0)} unique sources"
            )

    pdf.section_heading("4. THREAT DETECTION FINDINGS & EVIDENCE")
    if not findings:
        pdf.body_text("No rule-based threat indicators exceeded configured thresholds in this capture.")
    else:
        for item in findings:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.set_text_color(180, 35, 24)
            header_line = (
                f"[{item.get('severity', 'INFO').upper()}] {item.get('finding_id')} - "
                f"{item.get('category')} ({item.get('source_ip')} -> {item.get('destination_ip')}) "
                f"[Confidence: {item.get('confidence')}]"
            )
            pdf.multi_cell(0, 5.5, _pdf_safe_text(header_line), new_x="LMARGIN", new_y="NEXT")

            pdf.body_text(item.get("observed_behavior", ""), bold_prefix="Observed Fact: ")
            pdf.body_text(item.get("inferred_threat", ""), bold_prefix="Inferred Threat: ")

            ev_pairs = [f"{k}={v}" for k, v in item.get("evidence", {}).items()]
            pdf.body_text("; ".join(ev_pairs), bold_prefix="Evidence: ")
            pdf.ln(1)

    pdf.section_heading("5. AI SECURITY ANALYST EXPLANATIONS")
    pdf.body_text(
        f"{ai_block.get('analysis_mode', 'local_only')} ({ai_block.get('status_note', '')})",
        bold_prefix="Analysis Engine: ",
    )
    for raw_line in ai_block.get("analysis_markdown", "").splitlines():
        clean_line = raw_line.strip()
        if not clean_line or clean_line == "---":
            continue
        if clean_line.startswith("###"):
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(0, 5.5, _pdf_safe_text(clean_line), new_x="LMARGIN", new_y="NEXT")
        else:
            pdf.body_text(clean_line)

    pdf.section_heading("6. RECOMMENDED SOC INVESTIGATION STEPS")
    for idx, step in enumerate(report_data.get("recommended_investigation_steps", []), start=1):
        pdf.body_text(f"{idx}. {step}")

    pdf.output(str(pdf_path))


def generate_security_reports(
    pcap_meta: dict[str, Any],
    traffic_summary: dict[str, Any],
    threat_results: dict[str, Any],
    ai_insights: Optional[dict[str, Any]] = None,
    features: Optional[dict[str, Any]] = None,
    output_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Generate JSON, CSV, and PDF security reports plus a Markdown executive summary."""
    target_dir = Path(output_dir) if output_dir else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    original_name = pcap_meta.get("original_filename", "capture.pcap")
    saved_name = pcap_meta.get("saved_filename", original_name)
    stem = Path(saved_name).stem
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if ai_insights is None:
        compact_payload = build_compact_payload(traffic_summary, threat_results, features=features)
        offline_md = LocalSOCAnalyzer().analyze(compact_payload)
        ai_block = {
            "generated_at_utc": timestamp_utc,
            "analysis_mode": "local_only (auto-generated)",
            "status_note": "Generated offline SOC summary during report export.",
            "analysis_markdown": offline_md,
        }
    else:
        ai_block = {
            "generated_at_utc": ai_insights.get("generated_at_utc", timestamp_utc),
            "analysis_mode": ai_insights.get("analysis_mode", "local_only"),
            "status_note": ai_insights.get("status_note", ""),
            "analysis_markdown": ai_insights.get("analysis_markdown", ""),
        }

    total_bytes = int(traffic_summary.get("total_bytes", 0))
    report_data: dict[str, Any] = {
        "project_name": PROJECT_FULL_NAME,
        "pcap_filename": original_name,
        "forensic_stored_filename": saved_name,
        "analysis_timestamp_utc": timestamp_utc,
        "capture_metadata": {
            "file_size_bytes": pcap_meta.get("size_bytes", total_bytes),
            "file_size_human": pcap_meta.get("size_human", format_file_size(total_bytes)),
            "header_format": pcap_meta.get("header_format", "PCAP"),
            "encapsulation": pcap_meta.get("encapsulation", "Unknown"),
        },
        "traffic_overview": {
            "total_packets": int(traffic_summary.get("total_packets", 0)),
            "total_bytes": total_bytes,
            "total_bytes_human": format_file_size(total_bytes),
            "capture_duration_sec": traffic_summary.get("capture_duration_sec", 0.0),
            "avg_packets_per_sec": traffic_summary.get("avg_packets_per_sec", 0.0),
            "unique_source_ips": int(traffic_summary.get("unique_source_ips", 0)),
            "unique_destination_ips": int(traffic_summary.get("unique_destination_ips", 0)),
            "unique_destination_ports": int(traffic_summary.get("unique_destination_ports", 0)),
            "external_ip_count": int(traffic_summary.get("external_ip_count", 0)),
            "external_ips": traffic_summary.get("external_ips", []),
            "protocol_distribution": traffic_summary.get("protocol_distribution", []),
            "top_destination_ports": traffic_summary.get("top_destination_ports", []),
            "tcp_stats": traffic_summary.get("tcp_stats", {}),
            "dns_stats": traffic_summary.get("dns_stats", {}),
        },
        "important_source_ips": traffic_summary.get("top_source_ips", []),
        "important_destination_ips": traffic_summary.get("top_destination_ips", []),
        "threat_summary": {
            "overall_risk_level": threat_results.get("overall_risk_level", "Informational"),
            "total_findings": int(threat_results.get("total_findings", 0)),
            "severity_counts": threat_results.get("severity_counts", {}),
        },
        "threat_findings": threat_results.get("findings", []),
        "ai_explanations": ai_block,
        "recommended_investigation_steps": DEFAULT_INVESTIGATION_STEPS,
    }

    json_path = target_dir / f"{stem}_security_report.json"
    csv_path = target_dir / f"{stem}_security_report.csv"
    pdf_path = target_dir / f"{stem}_security_report.pdf"

    json_path.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
    _write_csv_report(csv_path, report_data)
    _write_pdf_report(pdf_path, report_data)

    exec_summary = build_executive_summary(report_data)
    logger.info("Generated JSON, CSV, and PDF security reports for %s", original_name)
    return {
        "report_data": report_data,
        "executive_summary_md": exec_summary,
        "json_path": str(json_path),
        "csv_path": str(csv_path),
        "pdf_path": str(pdf_path),
    }
