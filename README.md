# AutoVAPT

**Automated Vulnerability Assessment and Penetration Testing Framework**

AutoVAPT is a Python-based security assessment framework designed to automate reconnaissance, service enumeration, web technology detection, directory discovery, and basic security configuration checks.

The framework integrates multiple open-source security tools and consolidates their results into JSON and PDF reports.

## Features

- **Nmap:** Port and service discovery.
- **WhatWeb:** Web technology fingerprinting.
- **Subfinder:** Subdomain enumeration.
- **HTTPX:** HTTP service probing.
- **Katana:** Web crawling and endpoint discovery.
- **Gobuster:** Directory and file enumeration.
- **Nikto:** Web server security checks.
- **Web Authentication Audit:** Basic authentication and security-header observations.
- **Network Authentication Audit:** Local SSH and FTP configuration checks.
- **Brute Force Protection Audit:** Non-invasive checks for authentication protection indicators.
- **Reporting:** Consolidated JSON and PDF reports.

## Project Structure

```text
AutoVAPT/
├── autovapt.py
├── config.yaml
├── core/
├── modules/
├── reporting/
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
git clone <YOUR_REPOSITORY_URL>
cd AutoVAPT
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Ensure the required external security tools are installed and available in your system PATH.

## Usage

Run the framework:

```bash
python3 autovapt.py
```

Select the assessment option, enter the authorized target, and confirm permission before starting.

## Report Generation

Generate consolidated reports:

```bash
./venv/bin/python reporting/consolidated_report.py --target "http://127.0.0.1:8081/WebGoat"
```

Generated reports:

- `results/consolidated_report.json`
- `results/AutoVAPT_Report.pdf`

Individual scanner outputs are also stored in the `results/` directory.

## Important Limitations

- Use only against systems for which you have explicit authorization.
- Some authentication checks inspect local SSH and FTP services rather than the remote target.
- Brute Force Protection Audit is non-invasive and does not perform password-guessing attempts.
- Missing security headers or rate-limit indicators are observations, not automatically confirmed vulnerabilities.
- Scanner output requires manual validation before reporting a security vulnerability.

## Disclaimer

AutoVAPT is intended for educational purposes and authorized security assessments only. The developer is not responsible for unauthorized use or misuse of this tool.

## Author

Developed as a cybersecurity portfolio project focused on automated vulnerability assessment, reconnaissance, and security reporting.
