
import subprocess
from pathlib import Path


def run_whatweb(target, output_dir="results"):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    result_file = output_path / "whatweb_scan.txt"

    command = [
        "whatweb",
        "--color=never",
        "--log-brief", str(result_file),
        "--no-errors",
        target
    ]

    print(f"\n[+] Starting WhatWeb scan: {target}")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.stdout:
            print(result.stdout)

        if result.stderr:
            print(result.stderr)

        print(f"[+] Output saved to: {result_file}")
        return str(result_file)

    except FileNotFoundError:
        print("[-] WhatWeb is not installed.")
        return None

    except subprocess.TimeoutExpired:
        print("[-] WhatWeb scan timed out.")
        return None

    except Exception as error:
        print(f"[-] WhatWeb error: {error}")
        return None
