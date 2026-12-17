
import shutil
import subprocess
from pathlib import Path


def run_nikto(target, output_dir="results"):
    tool = shutil.which("nikto")

    if not tool:
        print("[ERROR] Nikto is not installed.")
        return None

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    # Nikto automatically appends the format extension
    output_file = Path(output_dir) / "nikto_scan"

    command = [
        tool,
        "-h", target,
        "-output", str(output_file),
        "-Format", "txt",
        "-timeout", "10",
        "-nointeractive"
    ]

    try:
        print("\n[INFO] Starting Nikto web server assessment...")

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600
        )

        generated_file = Path(str(output_file) + ".txt")

        if generated_file.exists():
            print("[SUCCESS] Nikto scan completed.")
            print(f"[SUCCESS] Results saved: {generated_file}")
            return str(generated_file)

        print("[ERROR] Nikto did not generate an output file.")
        print(result.stderr)
        return None

    except subprocess.TimeoutExpired:
        print("[ERROR] Nikto scan timed out.")
        return None

    except Exception as error:
        print(f"[ERROR] Nikto error: {error}")
        return None
