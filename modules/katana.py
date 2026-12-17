
import shutil
import subprocess
from pathlib import Path


def run_katana(target, output_dir="results"):
    tool = shutil.which("katana")

    if not tool:
        print("[ERROR] Katana is not installed.")
        return None

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    output_file = Path(output_dir) / "katana_urls.txt"

    command = [
        tool,
        "-u", target,
        "-d", "2",
        "-silent",
        "-rl", "5",
        "-o", str(output_file)
    ]

    try:
        print("\n[INFO] Starting Katana URL crawling...")

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180
        )

        if result.returncode != 0:
            print("[ERROR] Katana failed:")
            print(result.stderr)
            return None

        if output_file.exists():
            count = sum(
                1 for line in output_file.open()
                if line.strip()
            )
            print(f"[SUCCESS] Discovered URLs: {count}")
            print(f"[SUCCESS] Saved: {output_file}")
            return str(output_file)

        print("[WARNING] No output file generated.")
        return None

    except subprocess.TimeoutExpired:
        print("[ERROR] Katana scan timed out.")
        return None

    except Exception as error:
        print(f"[ERROR] {error}")
        return None
