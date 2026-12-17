
import shutil
import subprocess
from pathlib import Path


def run_gobuster(target, output_dir="results"):
    tool = shutil.which("gobuster")

    if not tool:
        print("[ERROR] Gobuster is not installed.")
        return None

    wordlist = "/usr/share/wordlists/dirb/common.txt"

    if not Path(wordlist).exists():
        print("[ERROR] Wordlist not found.")
        return None

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    output_file = Path(output_dir) / "gobuster_scan.txt"

    command = [
        tool,
        "dir",
        "-u", target.rstrip("/") + "/",
        "-w", wordlist,
        "-t", "5",
        "--timeout", "10s",
        "--exclude-length", "0",
        "-o", str(output_file),
        "-q"
    ]

    try:
        print("\n[INFO] Starting Gobuster directory enumeration...")

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300
        )

        if result.returncode != 0:
            print("[ERROR] Gobuster failed:")
            print(result.stderr)
            return None

        if output_file.exists():
            print("[SUCCESS] Gobuster scan completed.")
            print(f"[SUCCESS] Results saved: {output_file}")
            return str(output_file)

        print("[WARNING] No output file generated.")
        return None

    except subprocess.TimeoutExpired:
        print("[ERROR] Gobuster scan timed out.")
        return None

    except Exception as error:
        print(f"[ERROR] Gobuster error: {error}")
        return None
