"""
Report generator - produces HTML vulnerability assessment reports.
"""

import os
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from .scanner import ScanResult
from .cve_lookup import get_recommendations, detect_os_from_banners


def _collect_cves(scan_result: ScanResult) -> list[dict]:
    """Flatten all CVEs from all ports into a single sorted list."""
    all_cves = []
    for port in scan_result.open_ports:
        for cve in port.cves:
            entry = dict(cve)
            entry["port"] = port.port
            entry["service"] = port.service
            all_cves.append(entry)

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    all_cves.sort(key=lambda c: (severity_order.get(c["severity"], 5), -c["cvss_score"]))

    return all_cves


def generate_html_report(scan_result: ScanResult, output_path: str = None) -> str:
    """
    Generate an HTML report from scan results.
    """
    template_dir = Path(__file__).parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=True
    )
    template = env.get_template("report.html")

    all_cves = _collect_cves(scan_result)
    fingerprinted = sum(1 for p in scan_result.open_ports if p.version)
    critical_cves = sum(1 for c in all_cves if c["severity"] in ("CRITICAL", "HIGH"))
    recommendations = get_recommendations(scan_result)

    html = template.render(
        result=scan_result,
        all_cves=all_cves,
        total_cves=len(all_cves),
        critical_cves=critical_cves,
        fingerprinted=fingerprinted,
        recommendations=recommendations,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    if not output_path:
        safe_target = scan_result.target.replace("/", "_").replace(":", "_")
        output_path = f"recon_ninja_report_{safe_target}.html"

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path
