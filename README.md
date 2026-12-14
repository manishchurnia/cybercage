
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

















# 🛡️ CyberCage — AI-Powered PCAP Network Forensics & Threat Detection Platform

**CyberCage** is an end-to-end network forensics and Security Operations Center (SOC) analysis platform designed to automate the inspection of packet capture (`.pcap` and `.pcapng`) files. It combines high-speed local packet parsing, flow-based behavioral feature engineering, multi-vector heuristic threat detection, and privacy-gated **Google Gemini AI** incident analysis inside an interactive web dashboard.

---

## 1. Project Overview

### What is CyberCage?
During security incidents, malware infections, or unexplained network anomalies, security analysts capture live network traffic in PCAP format for post-incident investigation. **CyberCage** takes raw packet captures as input, extracts network flows and protocol metadata locally, scans for malicious behavioral patterns, and produces structured forensic insights and downloadable reports.

### Problems Solved by CyberCage
1. **High Packet Volume Bottlenecks:** Even a short network capture can contain tens of thousands of packets (e.g., 30,000+ packets), making manual packet-by-packet inspection in Wireshark slow and error-prone. CyberCage automates parsing and statistical aggregation in seconds.
2. **Signature Blind Spots:** Traditional signature checks miss behavioral anomalies like periodic Command-and-Control (C2) callbacks or covert DNS tunneling. CyberCage evaluates flow timing, byte ratios, port distributions, and query entropy to detect behavioral threats.
3. **Cloud Privacy & Data Leakage Risks:** Uploading raw `.pcap` files containing internal IP topologies, credentials, or sensitive payloads to external AI services poses a major security risk. CyberCage processes all packets 100% locally and only transmits a compact, anonymized statistical JSON summary to Google Gemini after explicit user authorization.
4. **Offline & Air-Gapped Readiness:** When internet connectivity or a Gemini API key is unavailable, CyberCage seamlessly falls back to a built-in **Deterministic Local SOC Engine** so every analysis and reporting feature remains operational.

---

## 2. How CyberCage Works (System Architecture & Pipeline)

CyberCage processes uploaded captures through a modular six-stage forensic pipeline:

```text
┌──────────────────────┐     ┌────────────────────────┐     ┌────────────────────────┐
│   1. PCAP Upload     │ ──▶ │  2. File & Integrity   │ ──▶ │  3. Streaming Packet   │
│  (.pcap / .pcapng)   │     │     Validation         │     │     Parsing            │
└──────────────────────┘     └────────────────────────┘     └────────────────────────┘
                                                                         │
┌──────────────────────┐     ┌────────────────────────┐     ┌────────────▼───────────┐
│  6. Forensic Report  │ ◀── │  5. Privacy-Gated AI   │ ◀── │  4. Feature Extraction │
│  Export (PDF/CSV/JSON│     │  & Local SOC Engine    │     │  & Threat Detection    │
└──────────────────────┘     └────────────────────────┘     └────────────────────────┘
```

### Detailed Stage-by-Stage Execution

#### Stage 1 & 2: Upload & Binary Integrity Validation (`utils/file_validator.py`)
* Validates file extensions (`.pcap`, `.pcapng`) and enforces configured upload size limits.
* Inspects raw binary **magic-byte headers** (`0xa1b2c3d4`, `0xd4c3b2a1`, `0x0a0d0d0a`, etc.) to reject corrupted, empty, or disguised non-PCAP files before parsing begins.
* Sanitizes filenames to prevent path traversal vulnerabilities and stores validated captures in `uploads/`.
* Queries Wireshark's `capinfos -M` utility to retrieve exact ground-truth packet counts and capture metadata.

#### Stage 3: High-Speed Packet Parsing (`modules/pcap_parser.py`)
* Invokes `tshark` via streaming subprocess execution to extract packet-level fields without loading massive captures entirely into memory:
  * Frame number, epoch timestamp, and frame length
  * Source IP (`ip.src` / `ipv6.src`) and Destination IP (`ip.dst` / `ipv6.dst`)
  * Transport protocol (`TCP`, `UDP`, `ICMP`, `DNS`, `HTTP`, `TLS`, etc.)
  * Source/Destination ports (`tcp.srcport`, `tcp.dstport`, `udp.srcport`, `udp.dstport`)
  * TCP control flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`)
  * DNS query names (`dns.qry.name`) and response metadata
* Includes an automatic **`Scapy` fallback parser** if `tshark` is not installed on the host system.

#### Stage 4A: Behavioral Feature Engineering (`modules/feature_extractor.py`)
* Groups raw packet records into bidirectional and unidirectional network flows (`Src IP -> Dst IP : Dst Port / Protocol`).
* Computes statistical and behavioral metrics per host and flow:
  * Packet rate (packets per second) and byte throughput (bytes per second)
  * Inter-arrival time (IAT) mean, standard deviation, and coefficient of variation (for periodicity/beaconing detection)
  * Outbound-to-inbound byte ratios (for exfiltration detection)
  * Unique destination port counts and SYN-to-ACK flag ratios (for scan and flood detection)
  * DNS query length, query frequency, and Shannon character entropy (for DNS tunneling detection)

#### Stage 4B: Traffic Profiling & Analytics (`modules/traffic_analyzer.py`)
* Generates high-level network telemetry across the entire capture:
  * Total packets, total transferred bytes, capture duration, and average throughput
  * Protocol breakdown (percentage and byte share per protocol)
  * Top Talkers (most active source IPs, destination IPs, and communicating host pairs)
  * Most targeted destination ports and time-series traffic distribution

#### Stage 4C: Multi-Vector Threat Detection (`modules/threat_detector.py`)
* Evaluates extracted behavioral features against configurable heuristic thresholds defined in `utils/config.py`.
* Generates structured threat alerts containing:
  * Threat category, severity level (`Low`, `Medium`, `High`, `Critical`), confidence score, offending source/target IPs, technical evidence metrics, and recommended mitigation actions.
* Calculates an aggregated **Overall Incident Risk Score (0–100)** for the capture.

#### Stage 5: Privacy-Gated AI & Offline SOC Analysis (`modules/ai_analyzer.py`)
* **Consent Gate:** External AI analysis is disabled by default. The analyst must explicitly tick an authorization checkbox in the **AI Insights** tab before any network call is permitted.
* **Data Minimization:** When authorized, CyberCage constructs a lightweight JSON telemetry summary (protocol totals, top talkers, risk score, and triggered rule alerts)—**never raw packet payloads or `.pcap` files**—and sends it to **Google Gemini (`gemini-3.5-flash-lite`)**.
* **Structured SOC Briefing:** Gemini returns an executive summary, attack chain interpretation, affected asset breakdown, and prioritized incident response steps.
* **Offline Deterministic Fallback:** If `GEMINI_API_KEY` is missing, invalid, or the machine is offline, CyberCage automatically runs its built-in rule-based SOC narrative generator.

#### Stage 6: Multi-Format Forensic Export (`modules/report_generator.py`)
* Exports the complete investigation state into three standard formats saved in `reports/` and downloadable directly from the UI:
  * **PDF Report:** Formatted executive & technical forensic report with risk summary, traffic statistics, threat alert cards, and AI/SOC remediation steps.
  * **CSV Export:** Tabular breakdown of detected threat alerts, offending IPs, severities, and evidence metrics for spreadsheet or SIEM ingestion.
  * **JSON Export:** Full machine-readable forensic bundle containing metadata, traffic metrics, alerts, and AI insights.

---

## 3. Detected Threat Vectors & Detection Logic

| Threat Vector | Description | Behavioral Indicators & Heuristics |
| :--- | :--- | :--- |
| **Port Scanning** | Network reconnaissance where an attacker probes multiple ports on one or more hosts to discover running services. | High number of distinct destination ports contacted by a single source IP within a short window, elevated `SYN` packets with low `ACK` completion rates. |
| **C2 Beaconing** | Automated, periodic check-ins from an infected internal host to an external Command & Control server. | Recurring connections between a `(Src IP, Dst IP)` pair exhibiting highly regular inter-arrival intervals (low IAT jitter / variance). |
| **DDoS / Traffic Flooding** | Volumetric packet floods or TCP SYN floods intended to exhaust bandwidth or server connection tables. | Extreme spikes in packets-per-second (PPS), heavy traffic concentration toward a single victim IP/port, or disproportionate `SYN` flood ratios. |
| **Data Exfiltration** | Unauthorized outbound transfer of large volumes of sensitive data to an external endpoint. | Anomalously high outbound-to-inbound byte ratio, sustained high-byte outbound flows, and transfers directed toward non-standard external IPs. |
| **DNS Tunneling** | Covert data exfiltration or C2 communication encoded inside DNS query subdomains. | Abnormally long DNS query domain names, high Shannon entropy in subdomain strings (encoded/encrypted payloads), and elevated DNS query frequency. |

---

## 4. Interactive Dashboard Workflow (6 Tabs)

1. **Upload PCAP:** Drag-and-drop `.pcap` / `.pcapng` uploader with instant magic-byte validation, file size check, and `capinfos` packet verification.
2. **Traffic Overview:** Displays KPI cards (total packets, total data volume, capture duration, unique IPs, overall risk score) and traffic timeline charts.
3. **Network Analysis:** Interactive breakdowns of protocol distribution, top source/destination talkers, active conversations, and destination port usage.
4. **Threat Detection:** Displays all triggered security alerts color-coded by severity (`Critical`, `High`, `Medium`, `Low`) with detailed technical evidence and affected endpoints.
5. **AI Insights:** Privacy-controlled interface to generate an AI incident briefing via Google Gemini (`gemini-3.5-flash-lite`) or inspect the Offline Local SOC Engine analysis.
6. **Reports:** One-click generation and download of **PDF**, **CSV**, and **JSON** forensic investigation reports.

---

## 5. Technology Stack & Tools Used

### Core Programming & UI Framework
* **Python 3.10+:** Core application runtime, packet processing pipeline, feature calculations, and automated testing.
* **Streamlit:** Interactive multi-tab web dashboard, state management, data tables, metric cards, and file upload/download components.

### Packet Capture & Network Inspection Tools
* **Wireshark CLI (`tshark`):** High-speed streaming packet dissection and field extraction across large PCAP files.
* **Wireshark CLI (`capinfos`):** Fast binary header inspection and exact packet count verification (`capinfos -M`).
* **Scapy:** Pure-Python packet manipulation library used both as a fallback PCAP parser and inside `scripts/generate_demo_pcap.py` to craft synthetic multi-attack PCAP files.

### Data Engineering & Analytics
* **Pandas:** Tabular packet/flow representation, group-by aggregations, protocol statistics, and time-series binning.
* **NumPy:** Fast numerical computations for inter-arrival variance, byte ratios, and statistical anomaly thresholds.

### Artificial Intelligence & Local SOC Engine
* **Google GenAI SDK (`google-genai`):** Connects to **Google Gemini (`gemini-3.5-flash-lite`)** to generate structured threat narratives and incident response guidance.
* **Deterministic Local SOC Engine:** Built-in offline analysis module ensuring full functionality without cloud access.

### Reporting, Configuration & Testing
* **FPDF2 / ReportLab:** Programmatic PDF forensic report generation.
* **python-dotenv:** Loads environment variables (`GEMINI_API_KEY`, model name, detection thresholds) securely from `.env`.
* **Python `logging`:** Writes structured execution and audit logs to `logs/`.
* **Pytest:** Automated unit and integration test suite validating file checks, parsers, threat heuristics, AI fallback behavior, and report exports.

---

## 6. Project Directory Structure

```text
cybercage/
├── app.py                        # Main Streamlit application & 6-tab SOC dashboard UI
├── modules/
│   ├── __init__.py
│   ├── pcap_parser.py            # Streaming tshark packet parser with Scapy fallback
│   ├── feature_extractor.py      # Flow-level & behavioral feature engineering
│   ├── traffic_analyzer.py       # Protocol, bandwidth, timeline & top-talker analytics
│   ├── threat_detector.py        # Multi-vector heuristic threat detection & risk scoring
│   ├── ai_analyzer.py            # Privacy-gated Gemini AI & offline SOC briefing engine
│   └── report_generator.py       # PDF, CSV, and JSON forensic report exporter
├── utils/
│   ├── __init__.py
│   ├── config.py                 # Centralized paths, Gemini model settings & thresholds
│   ├── file_validator.py         # Magic-byte header check, sanitization & capinfos counter
│   └── logger.py                 # Structured runtime & audit logging
├── scripts/
│   └── generate_demo_pcap.py     # Generates synthetic PCAPs with simulated cyberattacks
├── tests/
│   ├── __init__.py
│   └── test_cybercage.py         # Automated end-to-end pytest verification suite
├── uploads/                      # Validated PCAP storage directory (git-ignored)
├── processed/                    # Intermediate parsed flow artifacts (git-ignored)
├── reports/                      # Generated PDF, CSV, and JSON reports (git-ignored)
├── logs/                         # Application runtime logs (git-ignored)
├── .env.example                  # Template for environment variables
├── .gitignore                    # Excludes .env, venv/, logs/, and binary .pcap files
└── requirements.txt              # Python dependencies
```

---

## 7. Installation & Setup Guide

### Prerequisites
* **Operating System:** Kali Linux, Ubuntu/Debian, or macOS
* **Python:** Python 3.10 or higher
* **System Utilities:** `tshark` and `capinfos` (included with Wireshark CLI tools: `sudo apt install wireshark-common tshark`)

### Step 1: Clone the Repository
```bash
git clone [https://github.com/manishchurnia/cybercage.git](https://github.com/manishchurnia/cybercage.git)
cd cybercage
```

### Step 2: Create & Activate a Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Step 3: Configure Environment Variables (Optional for Cloud AI)
Copy `.env.example` to `.env` and insert your Gemini API key obtained from [Google AI Studio](https://aistudio.google.com/api-keys):
```bash
cp .env.example .env
```
Inside `.env`:
```env
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```
*(If no API key is configured, CyberCage automatically operates using its Offline Local SOC Engine.)*

### Step 4: Generate a Synthetic Demo PCAP (Optional)
To test all five threat detectors immediately without capturing live network traffic, run the included synthetic incident generator:
```bash
python scripts/generate_demo_pcap.py
```
This creates a sample `.pcap` file containing simulated port scans, C2 beacons, DNS tunneling queries, traffic floods, and outbound exfiltration flows.

### Step 5: Launch the CyberCage Dashboard
```bash
streamlit run app.py
```
Open **`http://localhost:8501`** in your web browser, upload a `.pcap` file, and navigate through the six analysis tabs.

### Step 6: Run the Automated Test Suite
```bash
pytest -v
```

---

## 8. Security & Privacy Controls

* **Local-First Packet Processing:** Raw packet captures never leave the local host machine.
* **Explicit Opt-In Cloud AI:** External Gemini API requests are strictly blocked until the user checks the consent box in the UI.
* **Credential Isolation:** Sensitive API keys are stored exclusively in `.env` and excluded from Git version control via `.gitignore`.
* **Input Sanitization:** All uploaded filenames and binary file headers are validated before processing to prevent malformed file crashes or path traversal issues.

---

## 9. Disclaimer

CyberCage is developed strictly for educational purposes, defensive network forensics, incident response training, and authorized security assessments. Only capture and analyze network traffic on systems and networks where you have explicit authorization.