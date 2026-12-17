
import re
import json
from pathlib import Path


def parse_whatweb_report(report_file):
    report_path = Path(report_file)

    if not report_path.exists():
        print(f"[ERROR] WhatWeb report not found: {report_file}")
        return []

    findings = []

    with report_path.open("r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            url_match = re.match(r"(https?://\S+)\s+\[(.*?)\]", line)

            if not url_match:
                continue

            url = url_match.group(1)
            status = url_match.group(2)

            technologies = re.findall(r"(?<!\w)([A-Za-z][A-Za-z0-9_-]*)\[([^\]]*)\]", line)

            observations = []

            for name, value in technologies:
                observations.append({
                    "name": name,
                    "value": value
                })

            findings.append({
                "scanner": "WhatWeb",
                "endpoint": url,
                "http_status": status,
                "observations": observations
            })

    return findings


def save_whatweb_findings(
    findings,
    output_file="results/whatweb_findings.json"
):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(findings, file, indent=4)

    print(f"[SUCCESS] WhatWeb findings saved: {output_path}")
