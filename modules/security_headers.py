
import requests
import json
from pathlib import Path


SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "Low",
        "description": "Strict-Transport-Security header is missing.",
        "recommendation": "Configure HSTS with an appropriate max-age policy."
    },
    "Content-Security-Policy": {
        "severity": "Low",
        "description": "Content-Security-Policy header is missing.",
        "recommendation": "Implement a suitable Content-Security-Policy."
    },
    "X-Frame-Options": {
        "severity": "Low",
        "description": "X-Frame-Options header is missing.",
        "recommendation": "Configure X-Frame-Options or CSP frame-ancestors."
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "description": "X-Content-Type-Options header is missing.",
        "recommendation": "Configure X-Content-Type-Options: nosniff."
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": "Referrer-Policy header is missing.",
        "recommendation": "Configure a suitable Referrer-Policy."
    },
    "Permissions-Policy": {
        "severity": "Low",
        "description": "Permissions-Policy header is missing.",
        "recommendation": "Restrict browser features not required by the application."
    }
}


def run_security_headers(target, output_file="results/security_headers_findings.json"):
    findings = []

    try:
        print("\n[INFO] Starting security header assessment...")

        response = requests.get(
            target,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": "AutoVAPT/1.0"}
        )

        print(f"[INFO] HTTP Status: {response.status_code}")

        for header, rule in SECURITY_HEADERS.items():

            if header not in response.headers:
                finding = {
                    "scanner": "Security Headers",
                    "type": "Missing Security Header",
                    "title": f"Missing {header}",
                    "severity": rule["severity"],
                    "endpoint": response.url,
                    "description": rule["description"],
                    "recommendation": rule["recommendation"]
                }

                findings.append(finding)
                print(f"[WARNING] Missing: {header}")

            else:
                print(f"[SUCCESS] Present: {header}")

        output_path = Path(output_file)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open("w", encoding="utf-8") as file:
            json.dump(findings, file, indent=4)

        print(f"\n[SUCCESS] Findings saved: {output_path}")
        print(f"[INFO] Total findings: {len(findings)}")

        return findings

    except requests.RequestException as error:
        print(f"[ERROR] Security header assessment failed: {error}")
        return []
