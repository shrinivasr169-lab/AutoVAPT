
import requests
import socket
import subprocess
import ftplib


def add_finding(findings, service, title, severity,
                description, recommendation):
    findings.append({
        "type": f"{service} Brute Force Protection",
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": recommendation
    })


def check_web_brute_force(findings, target):
    print("\n[INFO] Checking Web Login Protection...")

    try:
        response = requests.get(
            target,
            timeout=10,
            allow_redirects=True
        )

        headers = response.headers

        rate_limit_headers = [
            "Retry-After",
            "X-RateLimit-Limit",
            "RateLimit-Limit"
        ]

        detected = [
            header for header in rate_limit_headers
            if header in headers
        ]

        if detected:
            print("[INFO] Rate-limit related headers detected.")
        else:
            print("[INFO] No common rate-limit headers observed.")

            add_finding(
                findings,
                "Web",
                "Rate Limiting Not Evident",
                "Informational",
                "No common rate-limit headers were observed in the login page response. This does not prove rate limiting is absent.",
                "Verify login throttling and account lockout through authorized testing."
            )

        if "captcha" in response.text.lower():
            print("[INFO] CAPTCHA reference detected.")
        else:
            print("[INFO] CAPTCHA reference not observed.")

        print("[SUCCESS] Web login protection checks completed.")

    except requests.RequestException as error:
        print(f"[ERROR] Web check failed: {error}")


def check_ssh_brute_force(findings):
    print("\n[INFO] Checking SSH Brute Force Protection...")

    try:
        result = subprocess.run(
            ["sshd", "-T"],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            print("[ERROR] Unable to inspect SSH configuration.")
            return

        config = {}

        for line in result.stdout.splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                config[parts[0]] = parts[1]

        max_tries = int(config.get("maxauthtries", "6"))

        print(f"[INFO] SSH MaxAuthTries: {max_tries}")

        if max_tries > 4:
            add_finding(
                findings,
                "SSH",
                "Review SSH Authentication Attempt Limit",
                "Low",
                f"SSH MaxAuthTries is configured to {max_tries}.",
                "Review the authentication attempt limit and consider a stricter policy."
            )

        else:
            print("[SUCCESS] SSH authentication attempt limit is within the configured audit threshold.")

        if config.get("passwordauthentication") == "yes":
            print("[INFO] SSH password authentication is enabled.")

    except (subprocess.TimeoutExpired, FileNotFoundError,
            ValueError) as error:
        print(f"[ERROR] SSH check failed: {error}")


def check_ftp_brute_force(findings):
    print("\n[INFO] Checking FTP Brute Force Protection...")

    try:
        ftp = ftplib.FTP(timeout=3)
        response = ftp.connect("127.0.0.1", 21)

        print("[INFO] FTP service detected.")
        print(f"[INFO] FTP response: {response[:150]}")

        try:
            ftp.quit()
        except ftplib.Error:
            ftp.close()

        print(
            "[INFO] FTP account lockout and rate limiting "
            "cannot be confirmed through banner inspection."
        )

    except (OSError, ftplib.Error) as error:
        print(f"[INFO] FTP service unavailable: {error}")


def run_brute_force_test(target):
    print("\n[INFO] Starting Brute Force Protection Audit...")

    findings = []

    check_web_brute_force(findings, target)
    check_ssh_brute_force(findings)
    check_ftp_brute_force(findings)

    print("\n[SUCCESS] Brute Force Protection Audit completed.")
    print(f"[INFO] Total observations: {len(findings)}")

    return findings
