
# AutoVAPT

**Automated Vulnerability Assessment and Penetration Testing Framework**

AutoVAPT is a Python-based security assessment framework designed to automate reconnaissance, service enumeration, web technology detection, directory discovery, authentication checks, and security configuration assessments.

The framework integrates multiple open-source security tools and consolidates assessment findings into structured JSON and PDF reports.

## Features

- **Nmap:** Port scanning and service discovery.
- **WhatWeb:** Web technology fingerprinting.
- **Subfinder:** Subdomain enumeration.
- **HTTPX:** HTTP service probing and response analysis.
- **Katana:** Web crawling and endpoint discovery.
- **Gobuster:** Directory and file enumeration.
- **Nikto:** Web server security checks.
- **Security Headers:** Checks HTTP security headers such as HSTS, CSP, X-Frame-Options, and Referrer-Policy.
- **Web Authentication Audit:** Basic authentication security observations.
- **Network Authentication Audit:** Local SSH and FTP configuration checks.
- **Brute Force Protection Audit:** Non-invasive checks for authentication protection indicators.
- **Consolidated Reporting:** Generates JSON and PDF assessment reports.

## Project Structure

```text
AutoVAPT/
├── autovapt.py
├── config.yaml
├── core/
├── modules/
│   ├── security_headers.py
│   └── ...
├── reporting/
│   ├── consolidated_report.py
│   ├── nikto_parser.py
│   └── ...
├── results/
├── logs/
├── tests/
├── requirements.txt
└── README.md
```

## Requirements

- Kali Linux
- Python 3
- Nmap
- WhatWeb
- Subfinder
- HTTPX
- Katana
- Gobuster
- Nikto

## Installation

Clone the repository:

```bash
git clone https://github.com/shrinivasr169-lab/AutoVAPT.git
cd AutoVAPT
```

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Make sure all required external security tools are installed and available in your system PATH.

## Usage

Start AutoVAPT:

```bash
python3 autovapt.py
```

Follow the interactive menu and provide the target URL or domain.

Only assess systems for which you have explicit authorization.

## Generate Consolidated Report

After completing the assessment, generate the consolidated report:

```bash
./venv/bin/python reporting/consolidated_report.py --target "http://127.0.0.1:8081/WebGoat"
```

## Report Output

Generated reports are saved in the `results/` directory:

```text
results/
├── consolidated_report.json
└── AutoVAPT_Report.pdf
```

The consolidated report includes findings collected from the supported assessment modules.

## Limitations

- Scan results depend on target availability and external tool execution.
- Authentication checks are limited to the implemented observations.
- Network authentication checks inspect local SSH and FTP configurations.
- Brute-force protection checks are non-invasive and do not attempt password guessing.
- Missing security headers and rate-limiting indicators are observations, not automatically confirmed vulnerabilities.
- Manual validation is required before classifying findings as security vulnerabilities.

## Disclaimer

AutoVAPT is developed for educational purposes and authorized security assessments only.

The developer is not responsible for any misuse of this tool. Always obtain proper permission before testing any system.

## Author

**Shrinivas Rathod**

Cybersecurity | Vulnerability Assessment | Penetration Testing
