
from pathlib import Path

from modules.nmap import run_nmap
from modules.whatweb import run_whatweb
from core.logger import setup_logger
from core.validator import validate_target
from core.authorization import confirm_authorization


def run_assessment(target):
    logger = setup_logger()

    # Step 1: Validate target
    valid, message = validate_target(target)

    if not valid:
        logger.error(f"Invalid target: {message}")
        return None

    target = message

    # Step 2: Authorization
    if not confirm_authorization(target):
        logger.warning("Assessment cancelled by user.")
        return None

    # Step 3: Create results folder
    results_dir = Path("results")
    results_dir.mkdir(exist_ok=True)

    logger.info(f"Assessment started: {target}")

    scan_results = {}

    # Step 4: Nmap
    logger.info("Starting Nmap")
    scan_results["nmap"] = run_nmap(target)

    # Step 5: WhatWeb
    logger.info("Starting WhatWeb")
    scan_results["whatweb"] = run_whatweb(target)

    logger.info("Assessment completed")

    return scan_results
