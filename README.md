
# CyberCage — AI-Powered PCAP Analysis & Network Threat Detection System

CyberCage is a modular network forensics and Security Operations Center (SOC) triage platform built for Kali Linux. It combines deterministic packet extraction (`TShark` / `Scapy`), behavioral flow feature engineering (`Pandas`), multi-indicator rule-based threat detection, privacy-first `Gemini AI` incident contextualization, and multi-format forensic reporting (`JSON`, `CSV`, `PDF`) inside an interactive `Streamlit` + `Plotly` dashboard.

---

## System Architecture

```text
CYBER CAGE/
├── app.py                        # Streamlit SOC dashboard & interactive Plotly visualizations
├── modules/
│   ├── pcap_parser.py            # Streaming TShark / Scapy packet field extractor (CSV & JSON)
│   ├── traffic_analyzer.py       # Packet preprocessing, IP scope classification & traffic profiling
│   ├── feature_extractor.py      # Host & flow behavioral feature engineering
│   ├── threat_detector.py        # Multi-indicator rule-based threat detection engine
│   ├── ai_analyzer.py            # Modular Gemini AI provider + offline LocalSOCAnalyzer fallback
│   └── report_generator.py       # Forensic JSON, CSV, and PDF report generator
├── utils/
│   ├── config.py                 # Environment configuration & detection threshold defaults
│   ├── file_validator.py         # Filename sanitization, magic-byte & capinfos validation
│   └── logger.py                 # Centralized rotating file & console logger
├── scripts/
│   └── generate_demo_pcap.py     # Synthetic multi-threat PCAP generator for lab demos
├── tests/
│   └── test_cybercage.py         # End-to-end automated pipeline verification suite
├── uploads/                      # Validated PCAP staging directory
├── processed/                    # Extracted packet tables, features & telemetry summaries
├── reports/                      # Exported JSON, CSV & PDF forensic reports
└── logs/                         # Application audit logs