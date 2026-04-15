#!/usr/bin/env python3
"""
ReconNinja - Network Reconnaissance & Vulnerability Assessment Tool

A comprehensive port scanner with service fingerprinting and CVE lookup.
Generates professional HTML vulnerability assessment reports.

Usage:
    python main.py <target> [options]

Examples:
    python main.py scanme.nmap.org
    python main.py 192.168.1.1 -p 1-1024 --scan-type syn
    python main.py 192.168.1.0/24 --top-ports 1000
    python main.py example.com -p 22,80,443 --no-cve --output-json results.json
"""

import argparse
import json
import sys
import time
from datetime import datetime, timezone

from recon_ninja import __version__
from recon_ninja.scanner import (
    run_scan, parse_cidr,
    TOP_PORTS_SHORT, TOP_PORTS_1000
)
from recon_ninja.fingerprint import fingerprint_services
from recon_ninja.cve_lookup import (
    enrich_with_cves, detect_os_from_banners, get_recommendations
)
from recon_ninja.reporter import generate_html_report


# ─── ANSI Colors ───
class Colors:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


def banner():
    """Print the tool banner."""
    print(f"""{Colors.CYAN}
    ╦═╗┌─┐┌─┐┌─┐┌┐┌  ╔╗╔┬┌┐┌ ┬┌─┐
    ╠╦╝├┤ │  │ ││││  ║║║│││ │├─┤
    ╩╚═└─┘└─┘└─┘┘└┘  ╝╚╝┴┘└┘└┘┴ ┴
    {Colors.DIM}v{__version__} — Network Recon & Vuln Assessment{Colors.RESET}
    """)


def parse_ports(port_str: str) -> list[int]:
    """
    Parse port specification string.
    Supports: single (80), range (1-1024), comma-separated (22,80,443),
    and combinations (22,80,8000-9000).
    """
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"Invalid port: {port}")
            ports.add(port)
    return sorted(ports)


def progress_bar(current: int, total: int, width: int = 30) -> str:
    """Generate a text-based progress bar."""
    pct = current / total if total > 0 else 0
    filled = int(width * pct)
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {current}/{total} ({pct:.0%})"


def print_scan_progress(done: int, total: int, port_result):
    """Callback for port scan progress."""
    status = progress_bar(done, total)
    state_color = Colors.GREEN if port_result.state == "open" else Colors.DIM
    indicator = f"{state_color}●{Colors.RESET}" if port_result.state == "open" else ""
    print(f"\r  {Colors.DIM}Scanning:{Colors.RESET} {status} {indicator}  ", end="", flush=True)


def print_fingerprint_progress(done: int, total: int, port_result):
    """Callback for fingerprinting progress."""
    status = progress_bar(done, total)
    version = port_result.version or "..."
    print(f"\r  {Colors.DIM}Fingerprinting:{Colors.RESET} {status} {Colors.BLUE}{version[:30]}{Colors.RESET}  ",
          end="", flush=True)


def print_cve_progress(done: int, total: int, port_result):
    """Callback for CVE lookup progress."""
    status = progress_bar(done, total)
    n_cves = len(port_result.cves)
    cve_text = f"{n_cves} CVEs" if n_cves else "clean"
    color = Colors.RED if n_cves else Colors.GREEN
    print(f"\r  {Colors.DIM}CVE Lookup:{Colors.RESET} {status} {color}{cve_text}{Colors.RESET}  ",
          end="", flush=True)


def print_results_table(scan_result):
    """Print a summary table of open ports."""
    open_ports = scan_result.open_ports
    if not open_ports:
        print(f"\n  {Colors.YELLOW}No open ports found.{Colors.RESET}\n")
        return

    # Show OS hint if detected
    if scan_result.os_hint:
        print(f"\n  {Colors.MAGENTA}🖥  Likely OS:{Colors.RESET} {scan_result.os_hint}")

    print(f"\n  {Colors.BOLD}Open Ports Summary{Colors.RESET}")
    print(f"  {'─' * 72}")
    print(f"  {Colors.DIM}{'PORT':<10}{'STATE':<10}{'SERVICE':<15}{'VERSION':<35}{Colors.RESET}")
    print(f"  {'─' * 72}")

    for p in open_ports:
        state_color = Colors.GREEN
        version = p.version[:33] if p.version else "—"
        cve_marker = f" {Colors.RED}⚠ {len(p.cves)} CVEs{Colors.RESET}" if p.cves else ""
        print(f"  {Colors.CYAN}{p.port:<10}{Colors.RESET}"
              f"{state_color}{p.state:<10}{Colors.RESET}"
              f"{Colors.BLUE}{p.service:<15}{Colors.RESET}"
              f"{version:<35}{cve_marker}")

    print(f"  {'─' * 72}")


def print_cve_summary(scan_result):
    """Print CVE findings summary."""
    all_cves = []
    for port in scan_result.open_ports:
        for cve in port.cves:
            cve["_port"] = port.port
            cve["_service"] = port.service
            all_cves.append(cve)

    if not all_cves:
        print(f"\n  {Colors.GREEN}✓ No known CVEs found for detected services.{Colors.RESET}\n")
        return

    severity_colors = {
        "CRITICAL": Colors.RED,
        "HIGH": Colors.YELLOW,
        "MEDIUM": Colors.YELLOW,
        "LOW": Colors.GREEN,
    }

    print(f"\n  {Colors.BOLD}Vulnerability Findings{Colors.RESET}")
    print(f"  {'─' * 72}")

    for cve in all_cves[:10]:  # Show top 10
        color = severity_colors.get(cve["severity"], Colors.DIM)
        print(f"  {color}{cve['severity']:<10}{Colors.RESET}"
              f"{Colors.BOLD}{cve['cve_id']:<20}{Colors.RESET}"
              f"{Colors.DIM}port {cve['_port']}/{cve['_service']}{Colors.RESET}")
        print(f"  {Colors.DIM}  CVSS {cve['cvss_score']} — {cve['description'][:60]}...{Colors.RESET}")
        print()

    if len(all_cves) > 10:
        print(f"  {Colors.DIM}... and {len(all_cves) - 10} more (see HTML report){Colors.RESET}\n")


def print_recommendations(scan_result):
    """Print security recommendations."""
    recs = get_recommendations(scan_result)
    if not recs:
        return

    print(f"  {Colors.BOLD}Recommendations{Colors.RESET}")
    print(f"  {'─' * 72}")
    for rec in recs:
        icon = "🔴" if rec["severity"] == "HIGH" else "ℹ️ "
        print(f"  {icon} {Colors.BLUE}{rec['service']}{Colors.RESET}")
        print(f"     {Colors.DIM}{rec['recommendation']}{Colors.RESET}")
        print()


def export_json(scan_result, output_path: str):
    """Export scan results to JSON for pipeline integration."""
    data = {
        "target": scan_result.target,
        "ip": scan_result.ip,
        "scan_type": scan_result.scan_type,
        "os_hint": scan_result.os_hint,
        "duration": round(scan_result.duration, 2),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "open_ports": [
            {
                "port": p.port,
                "state": p.state,
                "service": p.service,
                "version": p.version,
                "banner": p.banner,
                "cves": p.cves,
            }
            for p in scan_result.open_ports
        ],
        "summary": {
            "total_scanned": len(scan_result.ports),
            "open": len(scan_result.open_ports),
            "total_cves": sum(len(p.cves) for p in scan_result.open_ports),
        }
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return output_path


def main():
    parser = argparse.ArgumentParser(
        prog="recon-ninja",
        description="🥷 ReconNinja — Network Reconnaissance & Vulnerability Assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python main.py scanme.nmap.org                     Scan top ports
  python main.py 192.168.1.1 -p 1-1024              Scan port range
  python main.py 192.168.1.0/24 --top-ports 1000    Scan subnet
  python main.py target.com -p 22,80,443 --no-cve   Skip CVE lookup
  python main.py target.com --scan-type syn          SYN scan (root)
  python main.py target.com -o report.html           Custom output path
  python main.py target.com --output-json scan.json  JSON export
  python main.py target.com --full                   All 65535 ports
        """
    )

    parser.add_argument("target",
                        help="Target hostname, IP address, or CIDR (e.g., 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default=None,
                        help="Port specification (e.g., 22,80,443 or 1-1024)")
    parser.add_argument("--top-ports", type=int, choices=[100, 1000],
                        default=None,
                        help="Scan top N most common ports (100 or 1000)")
    parser.add_argument("--full", action="store_true",
                        help="Scan all 65535 ports (slow!)")
    parser.add_argument("--scan-type", choices=["connect", "syn"],
                        default="connect",
                        help="Scan type: connect (default) or syn (requires root)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of concurrent threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Timeout per port in seconds (default: 2.0)")
    parser.add_argument("--no-fingerprint", action="store_true",
                        help="Skip banner grabbing and service fingerprinting")
    parser.add_argument("--no-cve", action="store_true",
                        help="Skip CVE lookup")
    parser.add_argument("--no-api", action="store_true",
                        help="Skip NVD API queries (use local CVE database only)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output path for HTML report")
    parser.add_argument("--output-json", default=None,
                        help="Export results to JSON file")
    parser.add_argument("--no-report", action="store_true",
                        help="Skip HTML report generation")
    parser.add_argument("-v", "--version", action="version",
                        version=f"%(prog)s {__version__}")

    args = parser.parse_args()

    banner()

    # ── Determine ports ──
    ports = None
    if args.full:
        ports = list(range(1, 65536))
        print(f"  {Colors.YELLOW}Ports:{Colors.RESET} ALL 65535 (this will take a while)")
    elif args.ports:
        try:
            ports = parse_ports(args.ports)
            print(f"  {Colors.DIM}Ports:{Colors.RESET} {len(ports)} specified")
        except ValueError as e:
            print(f"  {Colors.RED}Error: {e}{Colors.RESET}")
            sys.exit(1)
    elif args.top_ports == 1000:
        ports = TOP_PORTS_1000
        print(f"  {Colors.DIM}Ports:{Colors.RESET} Top {len(ports)} common ports")
    elif args.top_ports == 100:
        ports = TOP_PORTS_SHORT  # our default ~34 is close enough
        print(f"  {Colors.DIM}Ports:{Colors.RESET} Top {len(ports)} common ports")
    else:
        print(f"  {Colors.DIM}Ports:{Colors.RESET} Top {len(TOP_PORTS_SHORT)} common ports")

    # ── Handle CIDR targets ──
    targets = parse_cidr(args.target)
    if len(targets) > 1:
        print(f"  {Colors.MAGENTA}Targets:{Colors.RESET} {len(targets)} hosts from {args.target}")

    print(f"  {Colors.DIM}Scan type:{Colors.RESET} TCP {args.scan_type.upper()}")
    print(f"  {Colors.DIM}Threads:{Colors.RESET} {args.threads}")
    print()

    # ── Scan each target ──
    all_results = []

    for target_idx, target in enumerate(targets):
        if len(targets) > 1:
            print(f"  {Colors.BOLD}━━━ Target {target_idx + 1}/{len(targets)}: {target} ━━━{Colors.RESET}\n")

        # ── Phase 1: Port Scan ──
        print(f"  {Colors.BOLD}[1/3] Port Scanning{Colors.RESET}")
        try:
            scan_result = run_scan(
                target=target,
                ports=ports,
                scan_type=args.scan_type,
                threads=args.threads,
                timeout=args.timeout,
                callback=print_scan_progress,
            )
            print(f"\n  {Colors.GREEN}✓{Colors.RESET} Found {len(scan_result.open_ports)} open ports "
                  f"in {scan_result.duration:.2f}s\n")
        except ValueError as e:
            print(f"\n  {Colors.RED}Error: {e}{Colors.RESET}")
            if len(targets) > 1:
                continue
            sys.exit(1)
        except RuntimeError as e:
            print(f"\n  {Colors.RED}Error: {e}{Colors.RESET}")
            sys.exit(1)

        if not scan_result.open_ports:
            print(f"  {Colors.YELLOW}No open ports found.{Colors.RESET}\n")
            if len(targets) > 1:
                continue
            sys.exit(0)

        # ── Phase 2: Fingerprinting ──
        if not args.no_fingerprint:
            print(f"  {Colors.BOLD}[2/3] Service Fingerprinting{Colors.RESET}")
            fingerprint_services(
                scan_result,
                threads=min(args.threads, 20),
                timeout=args.timeout + 1,
                callback=print_fingerprint_progress,
            )
            identified = sum(1 for p in scan_result.open_ports if p.version)
            print(f"\n  {Colors.GREEN}✓{Colors.RESET} Identified {identified} service versions\n")

            # OS detection from banners
            os_hint = detect_os_from_banners(scan_result)
            if os_hint:
                scan_result.os_hint = os_hint
        else:
            print(f"  {Colors.DIM}[2/3] Fingerprinting skipped{Colors.RESET}\n")

        # ── Phase 3: CVE Lookup ──
        if not args.no_cve:
            print(f"  {Colors.BOLD}[3/3] CVE Lookup{Colors.RESET}")
            use_api = not args.no_api
            if not use_api:
                print(f"  {Colors.DIM}(API disabled — using local database only){Colors.RESET}")
            enrich_with_cves(
                scan_result,
                use_api=use_api,
                callback=print_cve_progress,
            )
            total_cves = sum(len(p.cves) for p in scan_result.open_ports)
            print(f"\n  {Colors.GREEN}✓{Colors.RESET} Found {total_cves} potential CVEs\n")
        else:
            print(f"  {Colors.DIM}[3/3] CVE lookup skipped{Colors.RESET}\n")

        # ── Results ──
        print_results_table(scan_result)
        print_cve_summary(scan_result)
        print_recommendations(scan_result)

        all_results.append(scan_result)

    # ── Use last (or only) result for reports ──
    if not all_results:
        print(f"  {Colors.YELLOW}No results to report.{Colors.RESET}")
        sys.exit(0)

    scan_result = all_results[-1] if len(all_results) == 1 else all_results[-1]

    # ── HTML Report ──
    if not args.no_report:
        report_path = generate_html_report(scan_result, args.output)
        print(f"  {Colors.GREEN}{Colors.BOLD}📄 HTML Report saved:{Colors.RESET} {report_path}")

    # ── JSON Export ──
    if args.output_json:
        json_path = export_json(scan_result, args.output_json)
        print(f"  {Colors.GREEN}{Colors.BOLD}📊 JSON exported:{Colors.RESET} {json_path}")

    if not args.no_report or args.output_json:
        print()

    print(f"  {Colors.DIM}Scan completed at "
          f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}{Colors.RESET}\n")


if __name__ == "__main__":
    main()
