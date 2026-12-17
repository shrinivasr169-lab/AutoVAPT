
from pathlib import Path

from modules.nmap import run_nmap
from modules.whatweb import run_whatweb
from modules.subfinder import run_subfinder
from modules.httpx_probe import run_httpx
from modules.katana import run_katana
from modules.gobuster import run_gobuster
from modules.nikto import run_nikto
from modules.security_headers import run_security_headers
from modules.web_auth_test import run_web_auth_test
from modules.network_auth_test import run_network_auth_test
from modules.brute_force_test import run_brute_force_test

from reporting.nmap_parser import (
    parse_nmap_report,
    save_nmap_findings
)

from reporting.nikto_parser import (
    parse_nikto_report,
    save_nikto_findings
)

from reporting.whatweb_parser import (
    parse_whatweb_report,
    save_whatweb_findings
)

from reporting.auth_parser import (
    parse_auth_findings,
    save_auth_findings
)

from core.logger import setup_logger
from core.validator import validate_target
from core.authorization import confirm_authorization


def run_assessment(target):
    logger = setup_logger()

    valid, message = validate_target(target)

    if not valid:
        logger.error(f"Invalid target: {message}")
        return None

    target = message

    if not confirm_authorization(target):
        logger.warning("Assessment cancelled.")
        return None

    Path("results").mkdir(exist_ok=True)

    logger.info(f"Assessment started: {target}")

    scan_results = {}

    # Nmap
    logger.info("Starting Nmap")
    scan_results["nmap"] = run_nmap(target)

    # WhatWeb
    logger.info("Starting WhatWeb")
    scan_results["whatweb"] = run_whatweb(target)

    # Subfinder
    logger.info("Starting Subfinder")
    scan_results["subfinder"] = run_subfinder(target)

    # HTTPX
    logger.info("Starting HTTPX")
    scan_results["httpx"] = run_httpx(target)

    # Katana
    logger.info("Starting Katana")
    scan_results["katana"] = run_katana(target)

    # Gobuster
    logger.info("Starting Gobuster")
    scan_results["gobuster"] = run_gobuster(target)

    # Nikto
    logger.info("Starting Nikto")
    scan_results["nikto"] = run_nikto(target)

    # Security Headers
    logger.info("Starting Security Headers Assessment")
    scan_results["security_headers"] = run_security_headers(target)

    # Web Authentication
    logger.info("Starting Web Authentication Checks")
    scan_results["web_auth"] = run_web_auth_test(target)

    # Network Authentication
    logger.info("Starting Network Authentication Checks")
    scan_results["network_auth"] = run_network_auth_test()

    # Brute Force Protection Audit
    logger.info("Starting Brute Force Protection Audit")
    scan_results["brute_force"] = run_brute_force_test(target)

    # Nmap Findings
    logger.info("Parsing Nmap findings")

    if scan_results["nmap"]:
        findings = parse_nmap_report(scan_results["nmap"])
        scan_results["nmap_findings"] = findings
        save_nmap_findings(findings)
        logger.info(f"Nmap ports identified: {len(findings)}")
    else:
        scan_results["nmap_findings"] = []
        logger.warning("Nmap report unavailable. Parsing skipped.")

    # WhatWeb Findings
    logger.info("Parsing WhatWeb findings")

    if scan_results["whatweb"]:
        findings = parse_whatweb_report(scan_results["whatweb"])
        scan_results["whatweb_findings"] = findings
        save_whatweb_findings(findings)
        logger.info(f"WhatWeb endpoints identified: {len(findings)}")
    else:
        scan_results["whatweb_findings"] = []
        logger.warning("WhatWeb report unavailable. Parsing skipped.")

    # Nikto Findings
    logger.info("Parsing Nikto findings")

    if scan_results["nikto"]:
        findings = parse_nikto_report(scan_results["nikto"])
        scan_results["nikto_findings"] = findings
        save_nikto_findings(findings)
        logger.info(f"Nikto findings identified: {len(findings)}")
    else:
        scan_results["nikto_findings"] = []
        logger.warning("Nikto report unavailable. Parsing skipped.")

    # Web Authentication Findings
    logger.info("Parsing Web Authentication findings")

    if scan_results["web_auth"] is not None:
        findings = parse_auth_findings(
            scan_results["web_auth"],
            scanner="Web Authentication"
        )

        scan_results["web_auth_findings"] = findings

        save_auth_findings(
            findings,
            "results/web_auth_findings.json"
        )

        logger.info(
            f"Web Authentication observations identified: {len(findings)}"
        )
    else:
        scan_results["web_auth_findings"] = []
        logger.warning("Web Authentication results unavailable.")

    # Network Authentication Findings
    logger.info("Parsing Network Authentication findings")

    if scan_results["network_auth"] is not None:
        findings = parse_auth_findings(
            scan_results["network_auth"],
            scanner="Network Authentication"
        )

        scan_results["network_auth_findings"] = findings

        save_auth_findings(
            findings,
            "results/network_auth_findings.json"
        )

        logger.info(
            f"Network Authentication observations identified: {len(findings)}"
        )
    else:
        scan_results["network_auth_findings"] = []
        logger.warning("Network Authentication results unavailable.")

    # Brute Force Protection Findings
    logger.info("Parsing Brute Force Protection findings")

    if scan_results["brute_force"] is not None:
        findings = parse_auth_findings(
            scan_results["brute_force"],
            scanner="Brute Force Protection Audit"
        )

        scan_results["brute_force_findings"] = findings

        save_auth_findings(
            findings,
            "results/brute_force_findings.json"
        )

        logger.info(
            f"Brute Force Protection observations identified: {len(findings)}"
        )
    else:
        scan_results["brute_force_findings"] = []
        logger.warning("Brute Force Protection results unavailable.")

    logger.info("Assessment completed")

    return scan_results
