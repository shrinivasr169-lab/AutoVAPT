
import re
import json
from pathlib import Path


def parse_nikto_report(report_file):
    report_path = Path(report_file)

    if not report_path.exists():
        print(f"[ERROR] Nikto report not found: {report_file}")
        return []

    findings = {}

    with report_path.open("r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            line = line.strip()

            if not line.startswith("+"):
                continue

            endpoint_match = re.search(r"\+ GET (\S+):", line)
            endpoint = endpoint_match.group(1) if endpoint_match else "Unknown"

            if "X-Content-Type-Options" in line or "x-content-type-options" in line.lower():
                finding = {
                    "scanner": "Nikto",
                    "type": "Missing Security Header",
                    "title": "Missing X-Content-Type-Options",
                    "severity": "Low",
                    "endpoint": endpoint,
                    "description": "X-Content-Type-Options header is missing.",
                    "recommendation": "Configure X-Content-Type-Options: nosniff."
                }

            elif "X-Frame-Options" in line:
                finding = {
                    "scanner": "Nikto",
                    "type": "Security Header Observation",
                    "title": "X-Frame-Options Deprecated Notice",
                    "severity": "Informational",
                    "endpoint": endpoint,
                    "description": "Nikto reports an X-Frame-Options deprecation notice.",
                    "recommendation": "Review Content-Security-Policy frame-ancestors configuration."
                }

            else:
                continue

            key = (finding["title"], finding["endpoint"])
            findings[key] = finding

    return list(findings.values())


def save_nikto_findings(findings, output_file="results/nikto_findings.json"):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(findings, file, indent=4)

    print(f"[SUCCESS] Nikto findings saved: {output_path}")
