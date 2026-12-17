
import subprocess
from pathlib import Path
from urllib.parse import urlparse


def run_nmap(target, output_dir="results"):
    parsed = urlparse(target)
    host = parsed.hostname

    if not host:
        print("[ERROR] Invalid target hostname.")
        return None

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    result_file = Path(output_dir) / "nmap_scan.txt"

    command = ["nmap", "-sV", "-T2"]

    if parsed.port:
        command.extend(["-p", str(parsed.port)])
    else:
        command.extend(["--top-ports", "100"])

    command.extend(["-oN", str(result_file), host])

    print(f"\n[+] Starting Nmap scan: {host}")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300
        )

        print(result.stdout)

        if result.returncode != 0:
            print("[ERROR]", result.stderr)
            return None

        print(f"[+] Nmap output saved: {result_file}")
        return str(result_file)

    except subprocess.TimeoutExpired:
        print("[ERROR] Nmap scan timed out.")
        return None

    except FileNotFoundError:
        print("[ERROR] Nmap is not installed.")
        return None

    except Exception as error:
        print(f"[ERROR] Nmap error: {error}")
        return None
