
import re
import json
from pathlib import Path


HEADER_RULES = {
    "strict-transport-security": {
        "title": "Missing Strict-Transport-Security",
        "severity": "Low",
        "description": "Strict-Transport-Security header is missing.",
        "recommendation": "Configure Strict-Transport-Security with an appropriate max-age and includeSubDomains policy."
    },
    "referrer-policy": {
        "title": "Missing Referrer-Policy",
        "severity": "Low",
        "description": "Referrer-Policy header is missing.",
        "recommendation": "Configure Referrer-Policy with a suitable policy such as strict-origin-when-cross-origin."
    },
    "x-content-type-options": {
        "title": "Missing X-Content-Type-Options",
        "severity": "Low",
        "description": "X-Content-Type-Options header is missing.",
        "recommendation": "Configure X-Content-Type-Options: nosniff."
    },
    "permissions-policy": {
        "title": "Missing Permissions-Policy",
        "severity": "Low",
        "description": "Permissions-Policy header is missing.",
        "recommendation": "Configure Permissions-Policy to restrict browser features that the application does not require."
    },
    "content-security-policy": {
        "title": "Missing Content-Security-Policy",
        "severity": "Low",
        "description": "Content-Security-Policy header is missing.",
        "recommendation": "Implement a Content-Security-Policy appropriate for the application."
    }
}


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

            lower_line = line.lower()

            matched = False

            for header, rule in HEADER_RULES.items():
                if header in lower_line and (
                    "suggested security header missing" in lower_line
                    or "header is not set" in lower_line
                ):
                    finding = {
                        "scanner": "Nikto",
                        "type": "Missing Security Header",
                        "title": rule["title"],
                        "severity": rule["severity"],
                        "endpoint": endpoint,
                        "description": rule["description"],
                        "recommendation": rule["recommendation"]
                    }
                    matched = True
                    break

            if not matched and "x-frame-options" in lower_line and "deprecated" in lower_line:
                finding = {
                    "scanner": "Nikto",
                    "type": "Security Header Observation",
                    "title": "X-Frame-Options Deprecated Notice",
                    "severity": "Informational",
                    "endpoint": endpoint,
                    "description": "Nikto reports that X-Frame-Options is deprecated in favor of Content-Security-Policy frame-ancestors.",
                    "recommendation": "Review and configure the Content-Security-Policy frame-ancestors directive."
                }
                matched = True

            if not matched:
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
