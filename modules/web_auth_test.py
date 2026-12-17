
import requests
from urllib.parse import urljoin, urlparse


def run_web_auth_test(target, output_dir="results"):
    print("\n[INFO] Starting Web Authentication Security Checks...")

    findings = []

    try:
        response = requests.get(
            target,
            timeout=15,
            allow_redirects=True
        )

        parsed = urlparse(response.url)

        # HTTPS check
        if parsed.scheme != "https":
            findings.append({
                "type": "Transport Security",
                "title": "HTTPS Not Used",
                "severity": "Medium",
                "description": "The login page is accessed over HTTP.",
                "recommendation": "Use HTTPS to protect credentials in transit."
            })

        # Password field check
        if 'type="password"' in response.text.lower():
            print("[INFO] Password field detected.")

        # Security headers
        headers_to_check = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Content-Type-Options"
        ]

        for header in headers_to_check:
            if header not in response.headers:
                findings.append({
                    "type": "Missing Security Header",
                    "title": f"Missing {header}",
                    "severity": "Informational",
                    "description": f"{header} header was not observed.",
                    "recommendation": f"Review and configure {header}."
                })

        # Session cookie checks
        for cookie in response.cookies:
            if cookie.name.lower() in ["jsessionid", "sessionid", "session"]:
                if not cookie.has_nonstandard_attr("HttpOnly") and not response.headers.get("Set-Cookie", "").lower().find("httponly") >= 0:
                    findings.append({
                        "type": "Cookie Security",
                        "title": "Session Cookie HttpOnly Attribute Not Observed",
                        "severity": "Low",
                        "description": "HttpOnly was not observed for the session cookie.",
                        "recommendation": "Configure the session cookie with HttpOnly."
                    })

        print(f"[SUCCESS] Authentication checks completed.")
        print(f"[INFO] Observations collected: {len(findings)}")

        return findings

    except requests.RequestException as error:
        print(f"[ERROR] Web authentication check failed: {error}")
        return None
