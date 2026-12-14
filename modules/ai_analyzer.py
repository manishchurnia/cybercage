import concurrent.futures
import json
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from google import genai
from google.genai import types

from utils.config import (
    AI_ENABLED,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    PROCESSED_DIR,
    get_gemini_api_key,
    get_gemini_model,
)
from utils.logger import get_logger

logger = get_logger("cybercage.ai")

MAX_PAYLOAD_CHARS = 12_000

SOC_SYSTEM_PROMPT = """You are a professional SOC cybersecurity analyst.
Analyze the supplied network traffic statistics and detection evidence.
Identify possible threats, explain the observed behavior, rank findings by severity, and provide recommended investigation steps.
Never claim that an attack is confirmed without sufficient evidence.
Distinguish facts from hypotheses.
If evidence is insufficient, explicitly say so.

Structure your response clearly using these exact Markdown headings:
### 1. Executive Incident Summary
### 2. Suspicious IP & Port Activity Analysis
### 3. Threat Pattern Interpretation (Scans, Beaconing, Volume & DNS)
### 4. Severity-Ranked Findings (Facts vs. Hypotheses)
### 5. Recommended SOC Investigation & Containment Steps
"""


def _redact_secret(text: str, secret: str) -> str:
    """Ensure API credentials are never exposed in logs or error messages."""
    if not text:
        return ""
    if secret and len(secret) > 4 and secret in text:
        return text.replace(secret, "[REDACTED_API_KEY]")
    return text


def build_compact_payload(
    traffic_summary: dict[str, Any],
    threat_results: dict[str, Any],
    features: Optional[dict[str, Any]] = None,
    max_chars: int = MAX_PAYLOAD_CHARS,
) -> dict[str, Any]:
    """
    Construct a bounded, privacy-safe summary dictionary containing only
    aggregated statistics and detection evidence (never raw PCAP payloads).
    """
    top_hosts = []
    if features and features.get("ip_features"):
        for h in features["ip_features"][:8]:
            top_hosts.append(
                {
                    "source_ip": h.get("source_ip"),
                    "ip_scope": h.get("ip_scope"),
                    "packet_count": h.get("packet_count"),
                    "connection_count": h.get("connection_count"),
                    "unique_dst_ips": h.get("unique_dst_ips"),
                    "unique_dst_ports": h.get("unique_dst_ports"),
                    "outbound_bytes": h.get("outbound_bytes"),
                    "inbound_bytes": h.get("inbound_bytes"),
                    "outbound_to_inbound_ratio": h.get("outbound_to_inbound_ratio"),
                    "tcp_syn_count": h.get("tcp_syn_count"),
                    "tcp_rst_count": h.get("tcp_rst_count"),
                    "dns_query_count": h.get("dns_query_count"),
                    "max_dns_domain_len": h.get("max_dns_domain_len"),
                }
            )

    compact_findings = []
    for f in threat_results.get("findings", [])[:15]:
        compact_findings.append(
            {
                "finding_id": f.get("finding_id"),
                "category": f.get("category"),
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "source_ip": f.get("source_ip"),
                "destination_ip": f.get("destination_ip"),
                "observed_behavior": f.get("observed_behavior"),
                "inferred_threat": f.get("inferred_threat"),
                "evidence": f.get("evidence"),
            }
        )

    payload: dict[str, Any] = {
        "traffic_overview": {
            "total_packets": traffic_summary.get("total_packets", 0),
            "total_bytes": traffic_summary.get("total_bytes", 0),
            "capture_duration_sec": traffic_summary.get("capture_duration_sec", 0.0),
            "avg_packets_per_sec": traffic_summary.get("avg_packets_per_sec", 0.0),
            "unique_source_ips": traffic_summary.get("unique_source_ips", 0),
            "unique_destination_ips": traffic_summary.get("unique_destination_ips", 0),
            "unique_destination_ports": traffic_summary.get("unique_destination_ports", 0),
            "external_ips": traffic_summary.get("external_ips", [])[:15],
            "protocol_distribution": traffic_summary.get("protocol_distribution", [])[:10],
            "top_source_ips": traffic_summary.get("top_source_ips", [])[:5],
            "top_destination_ips": traffic_summary.get("top_destination_ips", [])[:5],
            "top_destination_ports": traffic_summary.get("top_destination_ports", [])[:8],
            "tcp_stats": traffic_summary.get("tcp_stats", {}),
            "dns_stats": {
                "total_dns_packets": traffic_summary.get("dns_stats", {}).get("total_dns_packets", 0),
                "query_count": traffic_summary.get("dns_stats", {}).get("query_count", 0),
                "nxdomain_count": traffic_summary.get("dns_stats", {}).get("nxdomain_count", 0),
                "unique_domains": traffic_summary.get("dns_stats", {}).get("unique_domains", 0),
                "top_domains": traffic_summary.get("dns_stats", {}).get("top_domains", [])[:5],
            },
        },
        "host_behavioral_profiles": top_hosts,
        "rule_based_threat_summary": {
            "overall_risk_level": threat_results.get("overall_risk_level", "Informational"),
            "total_findings": threat_results.get("total_findings", 0),
            "severity_counts": threat_results.get("severity_counts", {}),
            "findings": compact_findings,
        },
    }

    # Enforce strict payload size cap before external transmission
    serialized = json.dumps(payload, indent=2)
    if len(serialized) > max_chars:
        payload["host_behavioral_profiles"] = payload["host_behavioral_profiles"][:4]
        payload["rule_based_threat_summary"]["findings"] = compact_findings[:8]
        serialized = json.dumps(payload, indent=2)
        if len(serialized) > max_chars:
            payload["traffic_overview"]["external_ips"] = payload["traffic_overview"]["external_ips"][:5]
            payload["rule_based_threat_summary"]["findings"] = compact_findings[:5]

    return payload


class BaseAIProvider(ABC):
    """Modular interface so LLM backends can be swapped without changing callers."""

    @abstractmethod
    def analyze(self, payload: dict[str, Any]) -> str:
        """Return a structured Markdown security analysis report."""


class GeminiAIProvider(BaseAIProvider):
    """Google Gemini API provider with timeout, retry backoff, and secret redaction."""

    def __init__(
        self,
        api_key: str,
        model_name: Optional[str] = None,
        timeout_sec: int = 30,
        max_retries: int = 2,
    ) -> None:
        self.api_key = api_key.strip()
        self.model_name = (model_name or "").strip() or "gemini-3.5-flash-lite"
        self.timeout_sec = timeout_sec
        self.max_retries = max_retries

    def _call_once(self, user_prompt: str) -> str:
        client = genai.Client(api_key=self.api_key)
        response = client.models.generate_content(
            model=self.model_name,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=SOC_SYSTEM_PROMPT,
                temperature=0.2,
                max_output_tokens=2048,
            ),
        )
        text = getattr(response, "text", "") or ""
        if not text.strip():
            raise RuntimeError("Gemini API returned an empty response.")
        return text.strip()

    def analyze(self, payload: dict[str, Any]) -> str:
        if not self.api_key or self.api_key == "your_gemini_api_key_here":
            raise ValueError("Gemini API key is missing or still set to placeholder.")

        user_prompt = (
            "Analyze the following summarized PCAP telemetry and rule-based detection evidence. "
            "Follow all SOC analytical rules strictly:\n\n"
            f"```json\n{json.dumps(payload, indent=2)}\n```"
        )

        last_error: Optional[Exception] = None
        for attempt in range(1, self.max_retries + 2):
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(self._call_once, user_prompt)
                    return future.result(timeout=self.timeout_sec)
            except concurrent.futures.TimeoutError:
                last_error = TimeoutError(
                    f"Gemini API request timed out after {self.timeout_sec}s (attempt {attempt})."
                )
                logger.warning("Gemini API timeout on attempt %d/%d", attempt, self.max_retries + 1)
            except Exception as exc:
                safe_msg = _redact_secret(str(exc), self.api_key)
                last_error = RuntimeError(f"Gemini API error (attempt {attempt}): {safe_msg}")
                logger.warning(
                    "Gemini API failure on attempt %d/%d: %s",
                    attempt,
                    self.max_retries + 1,
                    safe_msg,
                )

            if attempt <= self.max_retries:
                time.sleep(1.5 * attempt)

        raise last_error if last_error else RuntimeError("Gemini API analysis failed.")


class LocalSOCAnalyzer(BaseAIProvider):
    """
    Deterministic offline SOC analyst engine used when AI is disabled,
    unauthorized for cloud upload, or when the external API is unreachable.
    """

    def analyze(self, payload: dict[str, Any]) -> str:
        overview = payload.get("traffic_overview", {})
        threat_block = payload.get("rule_based_threat_summary", {})
        findings = threat_block.get("findings", [])
        hosts = payload.get("host_behavioral_profiles", [])

        total_pkts = overview.get("total_packets", 0)
        total_bytes = overview.get("total_bytes", 0)
        duration = overview.get("capture_duration_sec", 0.0)
        risk_level = threat_block.get("overall_risk_level", "Informational")
        ext_ips = overview.get("external_ips", [])
        top_ports = overview.get("top_destination_ports", [])
        dns_stats = overview.get("dns_stats", {})

        lines: list[str] = []
        lines.append("### 1. Executive Incident Summary")
        lines.append(
            f"Offline SOC triage reviewed **{total_pkts:,} packets** ({total_bytes:,} bytes) "
            f"captured over **{duration}s**. Based on deterministic heuristic rules, the overall "
            f"capture risk posture is **{risk_level}** with **{len(findings)} indicator(s)** requiring analyst review. "
            "All rule triggers represent observed behavioral anomalies rather than confirmed compromises until correlated with endpoint logs."
        )

        lines.append("\n### 2. Suspicious IP & Port Activity Analysis")
        if hosts:
            for h in hosts[:5]:
                lines.append(
                    f"- **Source `{h['source_ip']}` ({h['ip_scope']}):** Sent {h['packet_count']} packets across "
                    f"{h['connection_count']} logical connections to {h['unique_dst_ips']} destination host(s) and "
                    f"{h['unique_dst_ports']} unique port(s) (SYN={h['tcp_syn_count']}, RST={h['tcp_rst_count']})."
                )
        else:
            lines.append("- Insufficient IP-layer host telemetry to profile source endpoints.")

        if ext_ips:
            lines.append(f"- **External Endpoints Observed:** `{', '.join(ext_ips[:10])}`")
        else:
            lines.append("- **External Endpoints Observed:** None (traffic appears confined to private/non-routable address space).")

        if top_ports:
            port_summary = ", ".join(
                f"{p['destination_port']}/{p['transport_protocol']} ({p.get('service', 'Custom')}: {p['packet_count']} pkts)"
                for p in top_ports[:5]
            )
            lines.append(f"- **Most Active Destination Ports:** {port_summary}")

        lines.append("\n### 3. Threat Pattern Interpretation (Scans, Beaconing, Volume & DNS)")
        if not findings:
            lines.append(
                "- No automated rules for port scanning, volumetric flooding, periodic beaconing, asymmetric exfiltration, "
                "or DNS tunneling exceeded configured thresholds. Evidence is insufficient to suspect malicious activity from network headers alone."
            )
        else:
            categories_seen = {f["category"] for f in findings}
            if "Port Scanning" in categories_seen:
                lines.append(
                    "- **Scanning Behavior:** Rapid multi-port connection attempts with elevated unanswered `SYN` flags "
                    "indicate potential service discovery or reconnaissance probing."
                )
            if "Possible DDoS / Traffic Flood" in categories_seen:
                lines.append(
                    "- **Traffic Volume Surge:** Elevated packet-per-second rates and multi-source convergence suggest "
                    "potential volumetric or SYN-based flooding."
                )
            if "Possible Malware Beaconing" in categories_seen:
                lines.append(
                    "- **Periodic Beaconing:** Low-jitter recurring connections to a fixed destination/port are consistent "
                    "with automated C2 check-ins, though legitimate telemetry/NTP/monitoring agents can exhibit similar timing."
                )
            if "Possible Data Exfiltration" in categories_seen:
                lines.append(
                    "- **Outbound Volume Asymmetry:** High external upload volume relative to inbound bytes warrants inspection "
                    "to distinguish unauthorized data staging from legitimate cloud backups."
                )
            if "DNS Anomalies" in categories_seen:
                lines.append(
                    f"- **DNS Telemetry:** Observed {dns_stats.get('query_count', 0)} queries and "
                    f"{dns_stats.get('nxdomain_count', 0)} `NXDOMAIN` responses; long high-entropy subdomains suggest possible "
                    "DNS tunneling or DGA domain generation."
                )

        lines.append("\n### 4. Severity-Ranked Findings (Facts vs. Hypotheses)")
        if not findings:
            lines.append("- **Informational:** Baseline traffic only; no high-confidence threat indicators triggered.")
        else:
            for f in findings:
                lines.append(
                    f"- **[{f['severity'].upper()}] {f['finding_id']} — {f['category']} "
                    f"(`{f['source_ip']}` → `{f['destination_ip']}`, Confidence: {f['confidence']}):**\n"
                    f"  - *Observed Fact:* {f['observed_behavior']}\n"
                    f"  - *Analytical Hypothesis:* {f['inferred_threat']}"
                )

        lines.append("\n### 5. Recommended SOC Investigation & Containment Steps")
        lines.append("1. **Host & Process Triage:** Inspect active processes, scheduled tasks, and command history on flagged internal source IPs.")
        lines.append("2. **Threat Intelligence Enrichment:** Check external destination IPs and flagged DNS domains against internal reputation feeds and passive DNS logs.")
        lines.append("3. **Payload & Session Verification:** Inspect full packet payloads in Wireshark/TShark for flagged flows before applying firewall blocks.")
        lines.append("4. **Containment (If Confirmed):** Isolate compromised internal endpoints and block verified C2 destinations at the perimeter firewall.")

        return "\n".join(lines)


def generate_ai_insights(
    traffic_summary: dict[str, Any],
    threat_results: dict[str, Any],
    features: Optional[dict[str, Any]] = None,
    enable_ai: bool = AI_ENABLED,
    user_authorized: bool = False,
    api_key_override: Optional[str] = None,
    model_name: Optional[str] = None,
    stem: str = "capture",
    output_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Generate SOC security insights using Gemini API (when enabled, configured, and user-authorized)
    with automatic fallback to the deterministic LocalSOCAnalyzer.
    """
    target_dir = Path(output_dir) if output_dir else PROCESSED_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    ai_json_path = target_dir / f"{stem}_ai_insights.json"

    payload = build_compact_payload(traffic_summary, threat_results, features=features)
    active_key = (api_key_override if api_key_override is not None else get_gemini_api_key()).strip()
    active_model = (model_name if model_name else get_gemini_model()).strip()
    key_available = bool(active_key) and active_key != "your_gemini_api_key_here"

    local_engine = LocalSOCAnalyzer()
    mode_used = "local_only"
    status_note = ""
    analysis_markdown = ""

    if not enable_ai:
        status_note = "AI cloud analysis disabled by user; generated offline SOC analysis."
        analysis_markdown = local_engine.analyze(payload)
    elif not user_authorized:
        status_note = "External AI transmission not authorized by user; generated offline SOC analysis."
        analysis_markdown = local_engine.analyze(payload)
    elif not key_available:
        status_note = "GEMINI_API_KEY not configured in .env; generated offline SOC analysis."
        analysis_markdown = local_engine.analyze(payload)
    else:
        try:
            logger.info("Sending compact telemetry (%d chars) to Gemini model '%s'", len(json.dumps(payload)), active_model)
            gemini = GeminiAIProvider(api_key=active_key, model_name=active_model)
            analysis_markdown = gemini.analyze(payload)
            mode_used = f"gemini ({active_model})"
            status_note = f"Successfully analyzed summarized telemetry via {active_model}."
        except Exception as exc:
            safe_err = _redact_secret(str(exc), active_key)
            logger.error("Falling back to LocalSOCAnalyzer after Gemini error: %s", safe_err)
            mode_used = "local_fallback"
            status_note = f"Gemini API unavailable ({safe_err}); automatically fell back to offline SOC analysis."
            analysis_markdown = local_engine.analyze(payload)

    result = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "analysis_mode": mode_used,
        "status_note": status_note,
        "payload_char_size": len(json.dumps(payload)),
        "analysis_markdown": analysis_markdown,
        "ai_json_path": str(ai_json_path),
    }

    ai_json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    logger.info("AI insights generated (%s) -> %s", mode_used, ai_json_path.name)
    return result
