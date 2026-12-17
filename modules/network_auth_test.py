
import subprocess
import socket
import ftplib


def add_finding(findings, category, title, severity,
                description, recommendation):
    findings.append({
        "type": category,
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": recommendation
    })


def check_ssh(findings):
    print("\n[INFO] Checking local SSH service...")

    try:
        with socket.create_connection(("127.0.0.1", 22), timeout=2):
            print("[INFO] Local SSH service detected on port 22.")
    except OSError:
        print("[INFO] Local SSH service is not available.")
        return

    try:
        result = subprocess.run(
            ["sshd", "-T"],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            print("[ERROR] Unable to read SSH configuration.")
            return

        config = {}

        for line in result.stdout.splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                config[parts[0]] = parts[1]

        if config.get("passwordauthentication") == "yes":
            add_finding(
                findings, "SSH Configuration",
                "Password Authentication Enabled",
                "Informational",
                "SSH password authentication is enabled.",
                "Review whether key-based authentication is suitable."
            )

        if config.get("permitrootlogin") == "yes":
            add_finding(
                findings, "SSH Configuration",
                "Root Login Permitted", "High",
                "SSH root login is permitted.",
                "Disable direct root SSH login."
            )

        if config.get("permitemptypasswords") == "yes":
            add_finding(
                findings, "SSH Configuration",
                "Empty Password Authentication Allowed", "High",
                "SSH configuration permits empty passwords.",
                "Set PermitEmptyPasswords no."
            )

        max_tries = int(config.get("maxauthtries", "6"))

        if max_tries > 4:
            add_finding(
                findings, "SSH Configuration",
                "High Maximum Authentication Attempts", "Low",
                f"MaxAuthTries is configured to {max_tries}.",
                "Review and consider a lower MaxAuthTries value."
            )

        print("[SUCCESS] SSH configuration checks completed.")

    except (subprocess.TimeoutExpired, FileNotFoundError,
            ValueError) as error:
        print(f"[ERROR] SSH configuration check failed: {error}")


def check_ftp(findings):
    print("\n[INFO] Checking local FTP service...")

    ftp = ftplib.FTP(timeout=3)

    try:
        ftp.connect("127.0.0.1", 21)
        banner = ftp.getwelcome()

        print("[INFO] FTP service detected on port 21.")

        add_finding(
            findings, "FTP Service",
            "FTP Service Detected", "Informational",
            f"FTP service responded on port 21. Banner: {banner[:200]}",
            "Verify whether FTP is required. Prefer SFTP or FTPS."
        )

        # Check whether the server supports explicit FTPS.
        try:
            response = ftp.sendcmd("AUTH TLS")

            if response.startswith("234"):
                print("[INFO] Explicit FTPS (AUTH TLS) is supported.")
                tls_supported = True
            else:
                print("[WARNING] FTPS support could not be confirmed.")
                tls_supported = None

        except ftplib.error_perm:
            print("[WARNING] Explicit FTPS is not supported.")
            tls_supported = False

        except ftplib.Error as error:
            print(f"[INFO] FTPS detection inconclusive: {error}")
            tls_supported = None

    except (OSError, ftplib.Error) as error:
        print(f"[INFO] FTP service check failed: {error}")
        return

    finally:
        try:
            ftp.close()
        except OSError:
            pass

    if tls_supported is False:
        add_finding(
            findings, "FTP Transport Security",
            "FTP Without Explicit TLS Support", "Medium",
            "The FTP server did not support the explicit AUTH TLS upgrade.",
            "Use SFTP or configure FTPS to encrypt credentials and data."
        )

    elif tls_supported is None:
        print("[INFO] Cleartext transport status remains unverified.")

    # Perform anonymous login only through encrypted FTPS.
    if tls_supported is True:
        secure_ftp = ftplib.FTP_TLS(timeout=5)

        try:
            secure_ftp.connect("127.0.0.1", 21)
            secure_ftp.auth()
            secure_ftp.login("anonymous", "anonymous@example.com")
            secure_ftp.prot_p()

            add_finding(
                findings, "FTP Authentication",
                "Anonymous FTP Login Accepted", "Medium",
                "The FTP server accepted an anonymous login over FTPS.",
                "Disable anonymous access unless explicitly required."
            )

            print("[WARNING] Anonymous FTPS login was accepted.")

        except ftplib.error_perm:
            print("[INFO] Anonymous FTPS login was rejected.")

        except (OSError, ftplib.Error) as error:
            print(f"[INFO] Secure FTP login check unavailable: {error}")

        finally:
            try:
                secure_ftp.close()
            except OSError:
                pass


def run_network_auth_test(output_dir="results"):
    print("\n[INFO] Starting Network Authentication Security Checks...")

    findings = []

    check_ssh(findings)
    check_ftp(findings)

    print("\n[SUCCESS] Network Authentication checks completed.")
    print(f"[INFO] Total observations collected: {len(findings)}")

    return findings
