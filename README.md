# 🥷 ReconNinja

**Network Reconnaissance & Vulnerability Assessment Tool**

ReconNinja is a Python-based offensive security tool that combines port scanning, service fingerprinting, CVE lookup, and OS detection into a single streamlined workflow. It produces professional HTML reports with actionable security recommendations.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Tests](https://img.shields.io/badge/Tests-36%20passing-brightgreen)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

---

## Features

- **TCP Connect & SYN Scan** — Full connect scan (no root needed) or stealthy SYN scan (requires root/scapy)
- **CIDR Support** — Scan entire subnets with `192.168.1.0/24` notation
- **Banner Grabbing** — Protocol-aware probes for HTTP, SSH, FTP, SMTP, and more with TLS support
- **Service Fingerprinting** — Regex-based version extraction from banners
- **CVE Lookup** — CPE-based NIST NVD API queries + local database of known critical vulnerabilities
- **OS Detection** — Identifies target OS from service banners (Ubuntu, Debian, CentOS, Windows, etc.)
- **Security Recommendations** — Automatic remediation advice based on findings
- **HTML Reports** — Professional dark-themed reports with expandable banners, severity ratings, and CVSS scores
- **JSON Export** — Machine-readable output for pipeline integration
- **Multithreaded** — Configurable thread pool (default: 100 threads) for fast scanning
- **Flexible Port Spec** — Ranges (`1-1024`), lists (`22,80,443`), `--top-ports 1000`, or `--full` (all 65535)

## Quick Start

```bash
# Clone
git clone https://github.com/kami114hx/recon-ninja.git
cd recon-ninja

# Install dependencies
pip install -r requirements.txt

# Scan a target (Nmap's public test server)
python main.py scanme.nmap.org

# Scan specific ports
python main.py 192.168.1.1 -p 22,80,443,8080

# Scan a subnet
python main.py 192.168.1.0/24 --top-ports 1000

# Full range scan with SYN method (requires root)
sudo python main.py target.com --full --scan-type syn

# Quick scan without CVE lookup + JSON export
python main.py target.com --no-cve --output-json results.json
```

## Usage

```
usage: recon-ninja [-h] [-p PORTS] [--top-ports {100,1000}] [--full]
                   [--scan-type {connect,syn}] [-t THREADS] [--timeout TIMEOUT]
                   [--no-fingerprint] [--no-cve] [--no-api]
                   [-o OUTPUT] [--output-json OUTPUT_JSON]
                   [--no-report] [-v]
                   target

positional arguments:
  target                Target hostname, IP, or CIDR (e.g., 192.168.1.0/24)

options:
  -p, --ports           Port specification (e.g., 22,80,443 or 1-1024)
  --top-ports           Scan top N most common ports (100 or 1000)
  --full                Scan all 65535 ports
  --scan-type           connect (default, no root) or syn (requires root)
  -t, --threads         Concurrent threads (default: 100)
  --timeout             Timeout per port in seconds (default: 2.0)
  --no-fingerprint      Skip banner grabbing
  --no-cve              Skip CVE lookup
  --no-api              Use local CVE database only (no NVD API)
  -o, --output          Custom output path for HTML report
  --output-json         Export results to JSON file
  --no-report           Skip HTML report generation
```

## Example Output

### CLI
```
    ╦═╗┌─┐┌─┐┌─┐┌┐┌  ╔╗╔┬┌┐┌ ┬┌─┐
    ╠╦╝├┤ │  │ ││││  ║║║│││ │├─┤
    ╩╚═└─┘└─┘└─┘┘└┘  ╝╚╝┴┘└┘└┘┴ ┴
    v1.0.0 — Network Recon & Vuln Assessment

  [1/3] Port Scanning
  ✓ Found 2 open ports in 0.32s

  [2/3] Service Fingerprinting
  ✓ Identified 2 service versions

  🖥  Likely OS: Ubuntu 2ubuntu2.13

  [3/3] CVE Lookup
  ✓ Found 5 potential CVEs

  Open Ports Summary
  ────────────────────────────────────────
  PORT      STATE     SERVICE        VERSION
  22        open      ssh            OpenSSH_6.6.1p1     ⚠ 3 CVEs
  80        open      http           Apache/2.4.7        ⚠ 3 CVEs
```

### HTML Report

The generated report includes:
- Target metadata, scan configuration, and detected OS
- Summary statistics dashboard
- Port/service table with expandable banners (click to reveal full text)
- CVE cards sorted by severity with CVSS scores and NVD references
- Actionable security recommendations

## Architecture

```
recon_ninja/
├── scanner.py        # Port scanning engine (TCP Connect + SYN, CIDR)
├── fingerprint.py    # Banner grabbing & version detection
├── cve_lookup.py     # CVE enrichment (CPE-based NVD API + local DB)
│                     #   + OS detection + recommendations
├── reporter.py       # HTML report generator (Jinja2)
└── templates/
    └── report.html   # Report template

tests/
└── test_recon_ninja.py  # 36 unit tests
```

### Scan Pipeline

```
Target → Port Scan → Fingerprint → CVE Lookup → Report
  │          │            │             │           │
CIDR      TCP/SYN     Banner grab   CPE→NVD     HTML + JSON
parsing   threaded    TLS support   Local DB    OS detection
                      OS detection  Recs engine Recommendations
```

## How It Works

1. **Port Scanning**: Uses TCP connections (connect scan) or crafted SYN packets (via scapy) to determine port states. Supports CIDR notation for subnet scanning. Multithreaded with configurable concurrency.

2. **Service Fingerprinting**: Connects to open ports with protocol-specific probes (HTTP HEAD, etc.) or passive banner collection. Extracts version strings using regex patterns. Detects target OS from banner hints (e.g., `Ubuntu-2ubuntu2.13` in SSH banner).

3. **CVE Lookup**: Converts detected versions to CPE 2.3 format (e.g., `OpenSSH_6.6.1p1` → `cpe:2.3:a:openbsd:openssh:6.6.1`) for accurate NVD API queries. Falls back to an embedded database of critical CVEs when offline.

4. **Recommendations**: Automatically generates security advice based on findings — upgrade suggestions for outdated services, hardening tips for exposed protocols, and TLS enforcement for plaintext services.

5. **Reporting**: Renders results into a self-contained HTML report with a dark cybersecurity-themed UI. Supports JSON export for CI/CD pipeline integration.

## Tests

```bash
# Run all 36 tests
python -m unittest tests/test_recon_ninja.py -v

# Tests cover:
# - Banner → version extraction (9 cases)
# - CPE mapping (6 cases)
# - Local CVE database (5 cases)
# - OS detection from banners (3 cases)
# - CIDR parsing (5 cases)
# - Port specification parsing (6 cases)
# - Recommendation generation (2 cases)
```

## Disclaimer

⚠️ **This tool is intended for authorized security assessments only.** Unauthorized port scanning and vulnerability assessment of systems you do not own or have explicit written permission to test is illegal in most jurisdictions. Always obtain proper authorization before scanning any target. The author assumes no liability for misuse.

## License

MIT License — see [LICENSE](LICENSE) for details.
