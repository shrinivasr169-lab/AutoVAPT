import subprocess
import shutil
from pathlib import Path
from urllib.parse import urlparse
import ipaddress


def run_subfinder(target, output_dir="results"):

    parsed = urlparse(
        target if "://" in target else "https://" + target
    )

    domain = parsed.hostname

    if not domain:
        print("[-] Invalid domain or target.")
        return None

    # Check if target is an IP address
    try:
        ipaddress.ip_address(domain)
        print("[INFO] Subfinder skipped: IP address detected.")
        return None
    except ValueError:
        pass

    # Check Subfinder installation
    tool = shutil.which("subfinder")

    if not tool:
        print("[-] Subfinder is not installed.")
        return None

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    result_file = output_path / "subfinder_results.txt"

    command = [
        tool,
        "-d", domain,
        "-silent",
        "-o", str(result_file)
    ]

    print(f"\n[+] Starting Subfinder for: {domain}")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300,
            check=False
        )

        if result.returncode != 0:
            print("[-] Subfinder execution failed.")

            if result.stderr:
                print(result.stderr.strip())

            return None

        if result_file.exists():
            count = sum(
                1 for line in result_file.read_text(
                    encoding="utf-8",
                    errors="ignore"
                ).splitlines()
                if line.strip()
            )

            print(f"[+] Discovered {count} subdomains.")
            print(f"[+] Results saved: {result_file}")

            return str(result_file)

        print("[INFO] No subdomains discovered.")
        return None

    except subprocess.TimeoutExpired:
        print("[-] Subfinder timed out.")
        return None

    except Exception as error:
        print(f"[-] Subfinder error: {error}")
        return None
