# 🔍 UncDoe — Automated Threat Intelligence Tool

[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> UncDoe is a modular Python CLI tool that automatically collects WHOIS data, DNS records, subdomains, email breach data, open ports, and VirusTotal reputation — then scores the risk and generates a professional PDF report.

---

## 🎯 What It Does

Run a single command and get a complete OSINT dossier on any domain:

```bash
python uncdoe.py
# Or to bypass the interactive mode:
python uncdoe.py --target example.com
```

The tool aggregates intelligence from **6 public data sources**, applies a **custom 7-factor risk scoring algorithm**, and outputs a **structured PDF threat report** — reducing manual reconnaissance time by ~80%.

### Data Sources
| Source | Data Collected |
|--------|---------------|
| **WHOIS** | Registrar, creation/expiry dates, registrant info |
| **DNS** | A, AAAA, MX, NS, TXT, CNAME, SOA records + SPF/DMARC check |
| **Subdomain Scan** | Brute-force 50 common subdomains with threading |
| **VirusTotal** | Malicious/suspicious engine flags, categories, reputation |
| **Shodan** | Open ports, running services, CVEs, OS fingerprinting |
| **LeakCheck** | Domain breach history, affected accounts, data classes |

---

## 📦 Installation

### 1. Clone the repo
```bash
git clone https://github.com/UncDoe/UncDoe.git
cd UncDoe
```

### 2. Create a virtual environment
```bash
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure API keys
```bash
cp .env.example .env
# Edit .env and add your API keys
```

Get your free API keys (takes ~5 minutes each):
- **VirusTotal** → [virustotal.com](https://www.virustotal.com) (free, 4 req/min)
- **Shodan** → [shodan.io](https://www.shodan.io) (free, limited)
- **LeakCheck** → [leakcheck.io](https://leakcheck.io) (free public API)

> **Note:** The tool works without API keys — it will simply skip those modules and report what it can from WHOIS, DNS, and subdomain scans.

---

## 🚀 Usage

### Basic scan
```bash
python uncdoe.py --target example.com
```

### Custom output file
```bash
python uncdoe.py --target example.com --output my_report
```

### Positional target (shorthand)
```bash
python uncdoe.py example.com
```

### Skip specific modules
```bash
python uncdoe.py --target example.com --no-shodan --no-vt
```

### Full options
```
usage: uncdoe.py [-h] [-t TARGET] [-o OUTPUT] [--no-shodan] [--no-vt]
                 [--no-breach] [--threads THREADS] [target]

Options:
  -t, --target    Target domain to scan
  -o, --output    Output PDF file path
  --no-shodan     Skip Shodan lookup
  --no-vt         Skip VirusTotal lookup
  --no-breach     Skip breach/email leak check
  --threads       Subdomain brute-force threads (default: 20)
```

---

## 🏗️ Architecture — How This Works

```
uncdoe.py (CLI Entry Point)
│
├── Phase 1: Core Reconnaissance (concurrent)
│   ├── whois_module.py   → WHOIS registration data
│   ├── dns_module.py     → DNS record enumeration + SPF/DMARC
│   └── subdomain_module.py → Threaded subdomain brute-force
│
├── Phase 2: Threat Intelligence (concurrent)
│   ├── vt_module.py      → VirusTotal API v3
│   ├── shodan_module.py  → Shodan REST API
│   └── breach_module.py  → LeakCheck Public API
│
├── Phase 3: Risk Analysis
│   └── scorer.py         → 7-factor weighted scoring (0-100)
│
└── Phase 4: Report Generation
    └── report.py         → Professional PDF via fpdf2
```

### Risk Scoring Algorithm

The scorer evaluates 7 weighted factors and produces a normalized 0–100 score:

| Factor | Points | Condition |
|--------|--------|-----------|
| FTP (port 21) | +15 | Port open |
| Telnet (port 23) | +20 | Port open |
| RDP (port 3389) | +20 | Port open |
| SMB (port 445) | +15 | Port open |
| VirusTotal malicious | +30 | 1+ engines flag domain |
| VirusTotal suspicious | +15 | 1+ engines flag domain |
| Email breach data | +25 | Domain in breach database |
| Missing SPF | +10 | No SPF TXT record |
| Missing DMARC | +10 | No DMARC record |
| Subdomain exposure | +10 | >10 subdomains found |
| Known CVEs | +5 each | Up to 20 pts max |

**Severity Labels:**
- **0–25:** 🟢 Low
- **26–50:** 🟡 Medium
- **51–75:** 🔴 High
- **76–100:** 🟣 Critical

---

## 📄 Sample Report Structure

The generated PDF includes:

1. **Title Page** — Domain, timestamp, risk score badge
2. **Executive Summary** — Key findings at a glance
3. **WHOIS Information** — Registration details
4. **DNS Records** — All record types + email security status
5. **Subdomain Enumeration** — Discovered subdomains with IPs
6. **VirusTotal Reputation** — Engine flags and categories
7. **Shodan — Open Ports** — Services, versions, CVEs
8. **Breach Data** — Known breach history
9. **Risk Score Analysis** — Score breakdown table
10. **Recommendations** — Context-aware remediation steps

---

## 🛡️ Disclaimer

This tool is intended for **authorized security assessments** and **educational purposes only**. Always obtain proper authorization before scanning domains you do not own. The authors are not responsible for misuse of this tool.

---

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.

---

## Resume Line

> "Built UncDoe, an automated OSINT reconnaissance tool in Python that aggregates threat intelligence from 6 public data sources (WHOIS, DNS, Shodan, VirusTotal, LeakCheck, Subdomain enumeration), applies a custom 7-factor risk scoring algorithm, and auto-generates a structured PDF threat report — reducing manual recon time by ~80%."
