
import json
from pathlib import Path


def parse_auth_findings(findings, scanner="Web Authentication"):
    if not findings:
        return []

    parsed_findings = []

    for finding in findings:
        parsed_findings.append({
            "scanner": scanner,
            "type": finding.get("type", "Authentication Security"),
            "title": finding.get("title", "Unnamed Observation"),
            "severity": finding.get("severity", "Informational"),
            "description": finding.get("description", ""),
            "recommendation": finding.get("recommendation", "")
        })

    return parsed_findings


def save_auth_findings(
    findings,
    output_file="results/web_auth_findings.json"
):
    Path(output_file).parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(findings, file, indent=4)

    print(f"[SUCCESS] Authentication findings saved: {output_file}")
