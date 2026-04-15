"""
CVE lookup using public vulnerability databases.

Uses the NIST NVD API with CPE-based matching for accurate results.
Falls back to a local mapping of well-known vulnerabilities
for common services when the API is unreachable.
"""

import re
import json
import time
import urllib.request
import urllib.parse
import urllib.error
from dataclasses import dataclass
from typing import Optional

from .scanner import ScanResult, PortResult


@dataclass
class CVEEntry:
    """Single CVE record."""
    cve_id: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
    cvss_score: float
    published: str
    references: list[str]

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "published": self.published,
            "references": self.references,
        }


# ─── CPE mapping: version string → CPE 2.3 vendor:product ───
# Used to build proper CPE queries for NVD API
CPE_MAP = {
    "openssh":       ("openbsd", "openssh"),
    "apache":        ("apache", "http_server"),
    "nginx":         ("f5", "nginx"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "vsftpd":        ("vsftpd_project", "vsftpd"),
    "proftpd":       ("proftpd", "proftpd"),
    "pure-ftpd":     ("pureftpd", "pure-ftpd"),
    "mysql":         ("oracle", "mysql"),
    "postgresql":    ("postgresql", "postgresql"),
    "postfix":       ("postfix", "postfix"),
    "exim":          ("exim", "exim"),
    "redis":         ("redis", "redis"),
    "mongodb":       ("mongodb", "mongodb"),
    "lighttpd":      ("lighttpd", "lighttpd"),
    "tomcat":        ("apache", "tomcat"),
    "openssl":       ("openssl", "openssl"),
}


def _version_to_cpe(version_string: str) -> Optional[str]:
    """
    Convert a version string like 'OpenSSH_6.6.1p1' or 'Apache/2.4.7'
    into a CPE 2.3 match string like 'cpe:2.3:a:openbsd:openssh:6.6.1'.
    
    This is the key to getting accurate NVD results — keyword search
    returns garbage, CPE matching returns exactly what we need.
    """
    version_lower = version_string.lower()

    # Extract numeric version (e.g., 6.6.1 from OpenSSH_6.6.1p1)
    ver_match = re.search(r'(\d+\.\d+(?:\.\d+)?)', version_string)
    if not ver_match:
        return None
    ver_num = ver_match.group(1)

    # Find matching CPE vendor:product
    for key, (vendor, product) in CPE_MAP.items():
        if key in version_lower:
            return f"cpe:2.3:a:{vendor}:{product}:{ver_num}"

    return None


# ─── OS Detection from banners ───

OS_PATTERNS = [
    (r"Ubuntu[- ]?(\S*)", "Ubuntu"),
    (r"Debian[- ]?(\S*)", "Debian"),
    (r"CentOS[- ]?(\S*)", "CentOS"),
    (r"Red Hat[- ]?(\S*)", "Red Hat"),
    (r"Fedora[- ]?(\S*)", "Fedora"),
    (r"FreeBSD[- ]?(\S*)", "FreeBSD"),
    (r"Win(?:dows|32|64)[- ]?(\S*)", "Windows"),
    (r"el(\d+)", "RHEL/CentOS"),  # e.g. el7, el8
    (r"amzn(\d*)", "Amazon Linux"),
]


def detect_os_from_banners(scan_result: ScanResult) -> Optional[str]:
    """
    Attempt to identify the target OS from service banners.
    e.g. 'SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13' → 'Ubuntu'
    """
    for port in scan_result.open_ports:
        banner = port.banner
        if not banner:
            continue
        for pattern, os_name in OS_PATTERNS:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                detail = match.group(1).strip("- ()") if match.group(1) else ""
                if detail:
                    return f"{os_name} {detail}"
                return os_name
    return None


# ─── Known CVEs (offline fallback, expanded) ───

KNOWN_CVES = {
    "openssh": {
        "6.": [
            CVEEntry("CVE-2016-0777", "Information leak via roaming feature in OpenSSH client before 7.1p2",
                     "HIGH", 6.5, "2016-01-14", ["https://nvd.nist.gov/vuln/detail/CVE-2016-0777"]),
            CVEEntry("CVE-2015-5600", "MaxAuthTries bypass allows brute-force attacks in OpenSSH before 7.0",
                     "HIGH", 8.5, "2015-08-02", ["https://nvd.nist.gov/vuln/detail/CVE-2015-5600"]),
            CVEEntry("CVE-2016-10009", "Untrusted search path for ssh-agent forwarding via PKCS#11",
                     "HIGH", 7.3, "2017-01-05", ["https://nvd.nist.gov/vuln/detail/CVE-2016-10009"]),
        ],
        "7.": [
            CVEEntry("CVE-2020-15778", "scp command injection via crafted filenames",
                     "HIGH", 7.8, "2020-07-24", ["https://nvd.nist.gov/vuln/detail/CVE-2020-15778"]),
            CVEEntry("CVE-2016-20012", "User enumeration via timing side-channel",
                     "MEDIUM", 5.3, "2021-09-15", ["https://nvd.nist.gov/vuln/detail/CVE-2016-20012"]),
        ],
        "8.": [
            CVEEntry("CVE-2023-38408", "PKCS#11 remote code execution via ssh-agent forwarding",
                     "CRITICAL", 9.8, "2023-07-20", ["https://nvd.nist.gov/vuln/detail/CVE-2023-38408"]),
            CVEEntry("CVE-2023-51385", "OS command injection via user/host names with shell metacharacters",
                     "MEDIUM", 6.5, "2023-12-18", ["https://nvd.nist.gov/vuln/detail/CVE-2023-51385"]),
        ],
    },
    "apache": {
        "2.4.7": [
            CVEEntry("CVE-2017-15715", "Filename bypass in FilesMatch via newline character",
                     "HIGH", 8.1, "2018-03-26", ["https://nvd.nist.gov/vuln/detail/CVE-2017-15715"]),
            CVEEntry("CVE-2017-15710", "Out-of-bounds write in mod_authnz_ldap",
                     "HIGH", 7.5, "2018-03-26", ["https://nvd.nist.gov/vuln/detail/CVE-2017-15710"]),
            CVEEntry("CVE-2014-0226", "Race condition in mod_status allows heap buffer overflow",
                     "HIGH", 7.5, "2014-07-20", ["https://nvd.nist.gov/vuln/detail/CVE-2014-0226"]),
        ],
        "2.4.49": [
            CVEEntry("CVE-2021-41773", "Path traversal and remote code execution",
                     "CRITICAL", 9.8, "2021-10-05", ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]),
        ],
        "2.4.50": [
            CVEEntry("CVE-2021-42013", "Path traversal (bypass of CVE-2021-41773 fix)",
                     "CRITICAL", 9.8, "2021-10-07", ["https://nvd.nist.gov/vuln/detail/CVE-2021-42013"]),
        ],
    },
    "nginx": {
        "1.": [
            CVEEntry("CVE-2021-23017", "DNS resolver off-by-one heap write",
                     "HIGH", 7.7, "2021-06-01", ["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"]),
        ],
    },
    "vsftpd": {
        "2.3.4": [
            CVEEntry("CVE-2011-2523", "Backdoor in vsftpd 2.3.4 allows remote code execution",
                     "CRITICAL", 10.0, "2011-07-20", ["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"]),
        ],
    },
    "proftpd": {
        "1.3.5": [
            CVEEntry("CVE-2015-3306", "mod_copy arbitrary file read/write",
                     "CRITICAL", 10.0, "2015-05-18", ["https://nvd.nist.gov/vuln/detail/CVE-2015-3306"]),
        ],
    },
}


# ─── Automatic recommendations based on findings ───

RECOMMENDATIONS = {
    "openssh": {
        "outdated": "Upgrade OpenSSH to the latest stable version (9.x+). Older versions have known RCE and information disclosure vulnerabilities.",
        "general": "Disable root login (PermitRootLogin no), use key-based auth, disable unused auth methods.",
    },
    "apache": {
        "outdated": "Upgrade Apache HTTP Server to the latest 2.4.x release. Versions before 2.4.51 are vulnerable to path traversal attacks.",
        "general": "Disable server version disclosure (ServerTokens Prod), remove default pages, enable mod_security.",
    },
    "nginx": {
        "outdated": "Upgrade nginx to the latest stable version. Check for DNS resolver vulnerabilities.",
        "general": "Hide server version (server_tokens off), configure proper TLS, limit request sizes.",
    },
    "ftp": {
        "outdated": "FTP transmits credentials in plaintext. Consider migrating to SFTP or FTPS.",
        "general": "If FTP is required, enforce TLS (FTPS), disable anonymous access, restrict to specific directories.",
    },
    "http": {
        "general": "Port 80 serves unencrypted HTTP. Enforce HTTPS redirect. Add security headers (HSTS, CSP, X-Frame-Options).",
    },
}


def get_recommendations(scan_result: ScanResult) -> list[dict]:
    """Generate security recommendations based on scan findings."""
    recs = []
    seen_services = set()

    for port in scan_result.open_ports:
        service_key = port.service.lower()

        # Map service variants
        if service_key in ("ssh",):
            service_key = "openssh"
        elif service_key in ("http", "http-alt", "http-proxy"):
            if "apache" in port.version.lower():
                service_key = "apache"
            elif "nginx" in port.version.lower():
                service_key = "nginx"
            else:
                service_key = "http"
        elif service_key in ("ftp",):
            service_key = "ftp"

        if service_key in seen_services:
            continue
        seen_services.add(service_key)

        service_recs = RECOMMENDATIONS.get(service_key, {})

        # Add outdated recommendation if CVEs found
        if port.cves and "outdated" in service_recs:
            recs.append({
                "severity": "HIGH",
                "service": f"{port.service} (port {port.port})",
                "recommendation": service_recs["outdated"],
            })

        # Add general hardening recommendation
        if "general" in service_recs:
            recs.append({
                "severity": "INFO",
                "service": f"{port.service} (port {port.port})",
                "recommendation": service_recs["general"],
            })

    return recs


def _query_nvd_api(version_string: str, max_results: int = 10) -> list[CVEEntry]:
    """
    Query NIST NVD API for CVEs using CPE-based matching.
    
    CPE matching is far more accurate than keyword search.
    E.g. for OpenSSH_6.6.1p1, queries:
      cpeName=cpe:2.3:a:openbsd:openssh:6.6.1
    
    Falls back to keyword search if no CPE mapping exists.
    
    API docs: https://nvd.nist.gov/developers/vulnerabilities
    Rate limit: 5 requests per 30 seconds (without API key)
    """
    cves = []
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Try CPE-based query first (much more accurate)
    cpe_string = _version_to_cpe(version_string)

    if cpe_string:
        params = {
            "cpeName": cpe_string,
            "resultsPerPage": str(max_results),
        }
    else:
        # Fallback to keyword search
        search_term = version_string.replace("/", " ").replace("_", " ")
        params = {
            "keywordSearch": search_term,
            "resultsPerPage": str(max_results),
            "keywordExactMatch": "",
        }

    url = f"{base_url}?{urllib.parse.urlencode(params)}"

    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "ReconNinja/1.0 (Vulnerability Assessment Tool)"
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())

        for vuln in data.get("vulnerabilities", []):
            cve_data = vuln.get("cve", {})
            cve_id = cve_data.get("id", "")

            # Get description (English)
            descriptions = cve_data.get("descriptions", [])
            desc = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"),
                "No description available"
            )

            # Get CVSS score and severity
            metrics = cve_data.get("metrics", {})
            cvss_score = 0.0
            severity = "UNKNOWN"

            for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(version, [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    severity = cvss_data.get("baseSeverity",
                               metric_list[0].get("baseSeverity", "UNKNOWN"))
                    break

            refs = [
                r.get("url", "") for r in cve_data.get("references", [])[:3]
            ]

            published = cve_data.get("published", "")[:10]

            cves.append(CVEEntry(
                cve_id=cve_id,
                description=desc[:300],
                severity=severity.upper(),
                cvss_score=cvss_score,
                published=published,
                references=refs,
            ))

    except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError,
            TimeoutError, OSError):
        pass

    return cves


def _check_local_db(version_string: str) -> list[CVEEntry]:
    """Check the local known CVE database for matches."""
    results = []
    version_lower = version_string.lower()

    for software, version_map in KNOWN_CVES.items():
        if software in version_lower:
            for version_prefix, cves in version_map.items():
                if version_prefix in version_lower:
                    results.extend(cves)

    return results


def lookup_cves(port_result: PortResult, use_api: bool = True) -> list[CVEEntry]:
    """
    Look up known CVEs for a service based on its version string.
    Uses CPE-based queries for accurate NVD matching.
    """
    version = port_result.version
    service = port_result.service

    if not version and not service:
        return []

    all_cves = []

    # 1. Check local database first (fast, offline)
    if version:
        local_results = _check_local_db(version)
        all_cves.extend(local_results)

    # 2. Query NVD API with CPE matching (if enabled)
    if use_api and version:
        api_results = _query_nvd_api(version, max_results=10)

        # Deduplicate by CVE ID
        existing_ids = {c.cve_id for c in all_cves}
        for cve in api_results:
            if cve.cve_id not in existing_ids:
                all_cves.append(cve)

    # Sort by CVSS score (highest first)
    all_cves.sort(key=lambda c: c.cvss_score, reverse=True)

    return all_cves


def enrich_with_cves(scan_result: ScanResult, use_api: bool = True,
                     callback=None) -> ScanResult:
    """
    Enrich all open ports in a scan result with CVE data.
    Respects NVD rate limiting (5 req/30s without API key).
    """
    open_ports = scan_result.open_ports
    total = len(open_ports)

    for i, port_result in enumerate(open_ports):
        if port_result.version:
            cves = lookup_cves(port_result, use_api=use_api)
            port_result.cves = [c.to_dict() for c in cves]

            # Rate limiting for NVD API
            if use_api and i < total - 1:
                time.sleep(6)  # ~5 requests per 30 seconds

        if callback:
            callback(i + 1, total, port_result)

    return scan_result
