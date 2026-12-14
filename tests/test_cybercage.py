import io
import json
import tempfile
import unittest
from pathlib import Path

from modules.ai_analyzer import build_compact_payload, generate_ai_insights
from modules.feature_extractor import extract_features
from modules.pcap_parser import extract_packets
from modules.report_generator import generate_security_reports
from modules.threat_detector import detect_threats
from modules.traffic_analyzer import analyze_traffic
from scripts.generate_demo_pcap import build_demo_pcap
from utils.file_validator import save_and_validate_upload


class _MockUploadedFile(io.BytesIO):
    """Lightweight Streamlit UploadedFile stand-in for automated testing."""

    def __init__(self, filename: str, raw_bytes: bytes) -> None:
        super().__init__(raw_bytes)
        self.name = filename
        self.size = len(raw_bytes)


class TestCyberCagePipeline(unittest.TestCase):
    def test_rejects_spoofed_magic_bytes(self) -> None:
        fake = _MockUploadedFile("evil.pcap", b"This is plain text, not a PCAP!")
        is_valid, msg, meta = save_and_validate_upload(fake)
        self.assertFalse(is_valid)
        self.assertIn("signature", msg.lower())
        self.assertEqual(meta, {})

    def test_full_forensic_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pcap_file = build_demo_pcap(tmp / "demo_incident.pcap")

            # 1. Packet Extraction
            ext = extract_packets(pcap_file, output_dir=tmp)
            self.assertEqual(ext["packet_count"], 33)
            self.assertTrue(Path(ext["csv_path"]).exists())
            self.assertTrue(Path(ext["json_path"]).exists())

            # 2. Traffic Analysis
            summary = analyze_traffic(ext["csv_path"], output_dir=tmp)
            self.assertEqual(summary["total_packets"], 33)
            self.assertIn("45.33.32.156", summary["external_ips"])

            # 3. Feature Extraction
            feats = extract_features(ext["csv_path"], output_dir=tmp)
            hosts = {h["source_ip"]: h for h in feats["ip_features"]}
            self.assertEqual(hosts["192.168.1.50"]["unique_dst_ports"], 22)

            # 4. Rule-Based Threat Detection
            threats = detect_threats(
                ext["csv_path"],
                traffic_summary=summary,
                features=feats,
                output_dir=tmp,
            )
            categories = {f["category"] for f in threats["findings"]}
            self.assertIn("Port Scanning", categories)
            self.assertIn("Possible Malware Beaconing", categories)
            self.assertIn("DNS Anomalies", categories)

            # 5. AI Privacy Payload & Secret Redaction
            payload = build_compact_payload(summary, threats, features=feats)
            self.assertLessEqual(len(json.dumps(payload)), 12_000)

            fake_key = "AIzaSyTEST_SECRET_987654321"
            ai_res = generate_ai_insights(
                traffic_summary=summary,
                threat_results=threats,
                features=feats,
                enable_ai=True,
                user_authorized=True,
                api_key_override=fake_key,
                stem="demo_incident",
                output_dir=tmp,
            )
            self.assertNotIn(fake_key, ai_res["status_note"])
            self.assertIn("Executive Incident Summary", ai_res["analysis_markdown"])

            # 6. JSON, CSV, and PDF Report Generation
            pcap_meta = {
                "original_filename": "demo_incident.pcap",
                "saved_filename": "demo_incident.pcap",
                "size_bytes": pcap_file.stat().st_size,
                "size_human": "2.3 KB",
                "header_format": "PCAP",
                "encapsulation": "Ethernet",
            }
            rep = generate_security_reports(
                pcap_meta=pcap_meta,
                traffic_summary=summary,
                threat_results=threats,
                ai_insights=ai_res,
                features=feats,
                output_dir=tmp,
            )
            self.assertTrue(Path(rep["json_path"]).exists())
            self.assertTrue(Path(rep["csv_path"]).exists())
            pdf_bytes = Path(rep["pdf_path"]).read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
