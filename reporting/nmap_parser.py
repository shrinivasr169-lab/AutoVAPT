
import re
import json
from pathlib import Path


def parse_nmap_report(report_file):
    report_path = Path(report_file)

    if not report_path.exists():
        print(f"[ERROR] Nmap report not found: {report_file}")
        return []

    findings = []

    port_pattern = re.compile(
        r"^(\d+)/(\w+)\s+(open|closed|filtered)\s+(\S+)(?:\s+(.*))?$"
    )

    with report_path.open("r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            line = line.strip()

            match = port_pattern.match(line)

            if not match:
                continue

            port, protocol, state, service, version = match.groups()

            findings.append({
                "scanner": "Nmap",
                "type": "Port and Service Detection",
                "port": int(port),
                "protocol": protocol,
                "state": state,
                "service": service,
                "version": version.strip() if version else None
            })

    return findings


def save_nmap_findings(
    findings,
    output_file="results/nmap_findings.json"
):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(findings, file, indent=4)

    print(f"[SUCCESS] Nmap findings saved: {output_path}")
