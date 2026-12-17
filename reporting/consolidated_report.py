
import argparse
import json
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)


BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"

REPORT_FILES = [
    "nmap_findings.json",
    "whatweb_findings.json",
    "nikto_findings.json",
    "security_headers_findings.json",
    "web_auth_findings.json",
    "network_auth_findings.json",
    "brute_force_findings.json",
]


def load_reports():
    reports = {}

    for filename in REPORT_FILES:
        path = RESULTS_DIR / filename

        if not path.exists():
            reports[filename] = []
            print(f"[WARNING] Missing report: {filename}")
            continue

        try:
            with path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if not isinstance(data, list):
                print(f"[WARNING] Invalid report structure: {filename}")
                reports[filename] = []
                continue

            reports[filename] = data

        except (json.JSONDecodeError, OSError) as error:
            print(f"[WARNING] Could not read {filename}: {error}")
            reports[filename] = []

    return reports


def build_summary(reports):
    all_findings = []
    scanner_summary = {}
    severity_counts = Counter()

    for filename, findings in reports.items():
        scanner_name = filename.replace("_findings.json", "").replace("_", " ").title()

        scanner_summary[scanner_name] = len(findings)
        all_findings.extend(findings)

        for finding in findings:
            severity = finding.get("severity")

            if severity:
                severity_counts[str(severity).title()] += 1

    return {
        "total_records": len(all_findings),
        "severity_counts": dict(severity_counts),
        "scanner_summary": scanner_summary,
        "findings": all_findings
    }


def safe_text(value):
    if value is None:
        return "Not available"

    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)

    return escape(str(value)).replace("\n", "<br/>")


def create_pdf(report_data, target, output_file):
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontSize=23,
        leading=28,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#17365D"),
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#17365D"),
        spaceBefore=12,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="SmallText",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11
    ))

    styles.add(ParagraphStyle(
        name="FindingTitle",
        parent=styles["Heading3"],
        fontSize=10,
        leading=13,
        spaceAfter=4
    ))

    story = []

    generated_at = report_data["generated_at"]

    story.append(Paragraph("AutoVAPT", styles["ReportTitle"]))
    story.append(Paragraph(
        "Automated Web Application Security Assessment",
        styles["Heading2"]
    ))
    story.append(Spacer(1, 8))

    metadata = [
        ["Target", safe_text(target)],
        ["Generated", safe_text(generated_at)],
        ["Report Version", "1.0.0"],
        ["Assessment Type", "Authorized Security Assessment"]
    ]

    metadata_table = Table(metadata, colWidths=[38 * mm, 125 * mm])
    metadata_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F7")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold")
    ]))

    story.append(metadata_table)

    story.append(Paragraph("Executive Summary", styles["SectionHeading"]))

    summary = report_data["summary"]

    story.append(Paragraph(
        f"Total collected records: <b>{summary['total_records']}</b>",
        styles["BodyText"]
    ))
    story.append(Paragraph(
        "These records include technical observations, endpoint information, "
        "service details and security-related observations. "
        "They are not all confirmed vulnerabilities.",
        styles["SmallText"]
    ))

    story.append(Paragraph("Scanner Summary", styles["SectionHeading"]))

    scanner_rows = [["Scanner", "Records"]]

    for scanner, count in summary["scanner_summary"].items():
        scanner_rows.append([scanner, str(count)])

    scanner_table = Table(
        scanner_rows,
        colWidths=[120 * mm, 35 * mm],
        repeatRows=1
    )

    scanner_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F3F6FA")])
    ]))

    story.append(scanner_table)

    story.append(Paragraph("Severity Summary", styles["SectionHeading"]))

    severity_rows = [["Severity", "Count"]]

    if summary["severity_counts"]:
        for severity, count in summary["severity_counts"].items():
            severity_rows.append([severity, str(count)])
    else:
        severity_rows.append(["No severity data", "0"])

    severity_table = Table(severity_rows, colWidths=[120 * mm, 35 * mm])
    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 6)
    ]))

    story.append(severity_table)

    story.append(PageBreak())
    story.append(Paragraph("Detailed Observations", styles["SectionHeading"]))

    for index, finding in enumerate(report_data["findings"], start=1):
        scanner = finding.get("scanner", "Not specified")
        title = finding.get("title")

        if not title:
            if finding.get("port") is not None:
                title = f"Port {finding.get('port')} - {finding.get('service', 'Unknown service')}"
            elif finding.get("endpoint"):
                title = finding.get("endpoint")
            else:
                title = f"Observation {index}"

        severity = finding.get("severity", "Not classified")

        details = [
            f"<b>Scanner:</b> {safe_text(scanner)}",
            f"<b>Type:</b> {safe_text(finding.get('type'))}",
            f"<b>Severity:</b> {safe_text(severity)}"
        ]

        if finding.get("endpoint"):
            details.append(
                f"<b>Endpoint:</b> {safe_text(finding.get('endpoint'))}"
            )

        if finding.get("port") is not None:
            details.append(
                f"<b>Port:</b> {safe_text(finding.get('port'))}"
            )

        if finding.get("protocol"):
            details.append(
                f"<b>Protocol:</b> {safe_text(finding.get('protocol'))}"
            )

        if finding.get("state"):
            details.append(
                f"<b>State:</b> {safe_text(finding.get('state'))}"
            )

        if finding.get("service"):
            details.append(
                f"<b>Service:</b> {safe_text(finding.get('service'))}"
            )

        if finding.get("version"):
            details.append(
                f"<b>Version:</b> {safe_text(finding.get('version'))}"
            )

        if finding.get("http_status") is not None:
            details.append(
                f"<b>HTTP Status:</b> {safe_text(finding.get('http_status'))}"
            )

        if finding.get("description"):
            details.append(
                f"<b>Description:</b> {safe_text(finding.get('description'))}"
            )

        if finding.get("observations"):
            details.append(
                f"<b>Observations:</b> {safe_text(finding.get('observations'))}"
            )

        if finding.get("recommendation"):
            details.append(
                f"<b>Recommendation:</b> {safe_text(finding.get('recommendation'))}"
            )

        content = [
            Paragraph(f"{index}. {safe_text(title)}", styles["FindingTitle"])
        ]

        for detail in details:
            content.append(Paragraph(detail, styles["SmallText"]))

        content.append(Spacer(1, 8))
        story.append(KeepTogether(content))

    if not report_data["findings"]:
        story.append(Paragraph(
            "No findings or observations were available.",
            styles["BodyText"]
        ))

    story.append(Spacer(1, 12))
    story.append(Paragraph(
        "Disclaimer: This report contains automated assessment output. "
        "Observations require manual validation before being treated as "
        "security vulnerabilities. Empty scanner results do not prove "
        "that a service or security issue is absent.",
        styles["SmallText"]
    ))

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="AutoVAPT Security Assessment Report",
        author="AutoVAPT"
    )

    document.build(story)


def main():
    parser = argparse.ArgumentParser(
        description="Generate consolidated AutoVAPT JSON and PDF reports."
    )

    parser.add_argument(
        "--target",
        default="Not recorded",
        help="Assessed target URL"
    )

    args = parser.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print("[INFO] Loading scanner reports...")
    reports = load_reports()

    summary = build_summary(reports)

    report_data = {
        "project": "AutoVAPT",
        "version": "1.0.0",
        "target": args.target,
        "generated_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "summary": {
            "total_records": summary["total_records"],
            "severity_counts": summary["severity_counts"],
            "scanner_summary": summary["scanner_summary"]
        },
        "findings": summary["findings"]
    }

    json_file = RESULTS_DIR / "consolidated_report.json"
    pdf_file = RESULTS_DIR / "AutoVAPT_Report.pdf"

    with json_file.open("w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    print(f"[SUCCESS] Consolidated JSON saved: {json_file}")

    create_pdf(report_data, args.target, pdf_file)

    print(f"[SUCCESS] PDF report saved: {pdf_file}")
    print(f"[INFO] Total records included: {summary['total_records']}")
    print("[SUCCESS] Report generation completed.")


if __name__ == "__main__":
    main()
