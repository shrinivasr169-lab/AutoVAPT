
import shutil
import subprocess
from pathlib import Path


def run_httpx(target, output_dir="results"):
    tool = shutil.which("httpx")

    if not tool:
        print("[ERROR] ProjectDiscovery httpx is not installed.")
        return None

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    output_file = Path(output_dir) / "httpx_scan.jsonl"

    command = [
        tool,
        "-u", target,
        "-status-code",
        "-title",
        "-tech-detect",
        "-web-server",
        "-follow-redirects",
        "-rate-limit", "5",
        "-timeout", "10",
        "-retries", "1",
        "-silent",
        "-json",
        "-o", str(output_file)
    ]

    try:
        print("[INFO] Starting HTTP probing with httpx...")

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode != 0:
            print("[ERROR] httpx scan failed:")
            print(result.stderr)
            return None

        if output_file.exists():
            print(f"[SUCCESS] Results saved: {output_file}")
            return str(output_file)

        print("[WARNING] No results generated.")
        return None

    except subprocess.TimeoutExpired:
        print("[ERROR] httpx scan timed out.")
        return None

    except Exception as error:
        print(f"[ERROR] {error}")
        return None
