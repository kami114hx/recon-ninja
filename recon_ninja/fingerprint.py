"""
Service fingerprinting via banner grabbing and protocol probing.
"""

import socket
import ssl
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from .scanner import ScanResult, PortResult

# Protocol-specific probes to elicit banners
PROBES = {
    "http": b"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ReconNinja/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    "https": b"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ReconNinja/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    "smtp": None,  # SMTP sends banner on connect
    "ftp": None,   # FTP sends banner on connect
    "ssh": None,   # SSH sends banner on connect
    "pop3": None,
    "imap": None,
}

# Ports that use TLS/SSL
TLS_PORTS = {443, 465, 636, 993, 995, 8443}

# Regex patterns for version extraction
VERSION_PATTERNS = [
    # SSH: OpenSSH_8.9p1
    (r"(OpenSSH[_/]\S+)", "ssh"),
    # Apache: Apache/2.4.52
    (r"(Apache[/]\S+)", "http"),
    # nginx: nginx/1.18.0
    (r"(nginx[/]\S+)", "http"),
    # Microsoft IIS
    (r"(Microsoft-IIS[/]\S+)", "http"),
    # FTP servers
    (r"(vsftpd\s+[\d.]+)", "ftp"),
    (r"(ProFTPD\s+\S+)", "ftp"),
    (r"(Pure-FTPd)", "ftp"),
    # MySQL
    (r"(\d+\.\d+\.\d+.*?MySQL)", "mysql"),
    # PostgreSQL
    (r"(PostgreSQL\s+\S+)", "postgresql"),
    # Postfix SMTP
    (r"(Postfix)", "smtp"),
    (r"(Exim\s+\S+)", "smtp"),
    # Generic Server header
    (r"Server:\s*(.+?)(?:\r|\n)", "http"),
    # Generic version grab
    (r"(\S+[/]\d+\.\d+(?:\.\d+)?)", "generic"),
]


def grab_banner(ip: str, port: int, service: str = "",
                timeout: float = 3.0) -> tuple[str, str]:
    """
    Grab banner from a service by connecting and optionally
    sending a protocol-specific probe.
    
    Returns:
        Tuple of (banner_text, detected_version)
    """
    banner = ""
    use_tls = port in TLS_PORTS or service in ("https", "imaps", "pop3s", "smtps")

    # Determine probe
    probe = PROBES.get(service)
    if isinstance(probe, bytes) and b"{host}" in probe:
        probe = probe.replace(b"{host}", ip.encode())

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=ip)

        # Some services send banner immediately on connect
        if probe is None:
            try:
                banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            except socket.timeout:
                pass
        else:
            sock.sendall(probe)
            try:
                banner = sock.recv(4096).decode("utf-8", errors="replace").strip()
            except socket.timeout:
                pass

        # If no banner yet, try a generic probe
        if not banner:
            try:
                sock.sendall(b"\r\n\r\n")
                banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            except (socket.timeout, OSError):
                pass

        sock.close()

    except (socket.timeout, ConnectionRefusedError, OSError):
        pass
    except ssl.SSLError:
        # Try without TLS as fallback
        if use_tls:
            return grab_banner_plain(ip, port, probe, timeout)

    version = extract_version(banner)
    return banner[:500], version  # cap banner length


def grab_banner_plain(ip: str, port: int, probe: Optional[bytes],
                      timeout: float) -> tuple[str, str]:
    """Fallback banner grab without TLS."""
    banner = ""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        if probe:
            sock.sendall(probe)
        banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
        sock.close()
    except (socket.timeout, ConnectionRefusedError, OSError):
        pass

    version = extract_version(banner)
    return banner[:500], version


def extract_version(banner: str) -> str:
    """Extract software version from banner using regex patterns."""
    if not banner:
        return ""

    for pattern, _ in VERSION_PATTERNS:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return match.group(1).strip()

    return ""


def get_tls_info(ip: str, port: int, timeout: float = 3.0) -> dict:
    """Extract TLS certificate information."""
    info = {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as tls_sock:
                cert = tls_sock.getpeercert(binary_form=False)
                if cert:
                    info["subject"] = dict(x[0] for x in cert.get("subject", []))
                    info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                    info["expires"] = cert.get("notAfter", "")
                    info["serial"] = cert.get("serialNumber", "")

                info["protocol"] = tls_sock.version()
                cipher = tls_sock.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["cipher_bits"] = cipher[2]

    except (socket.timeout, ConnectionRefusedError, OSError, ssl.SSLError):
        pass

    return info


def fingerprint_services(scan_result: ScanResult, threads: int = 20,
                         timeout: float = 3.0, callback=None) -> ScanResult:
    """
    Run banner grabbing and fingerprinting on all open ports.
    
    Modifies the ScanResult in-place, adding banner and version
    information to each open PortResult.
    """
    open_ports = scan_result.open_ports
    if not open_ports:
        return scan_result

    total = len(open_ports)
    done = 0

    def fingerprint_port(port_result: PortResult):
        nonlocal done
        banner, version = grab_banner(
            scan_result.ip, port_result.port,
            port_result.service, timeout
        )
        port_result.banner = banner
        if version:
            port_result.version = version

        # Update service name based on banner if still generic
        if port_result.service == "unknown" and banner:
            if "SSH" in banner:
                port_result.service = "ssh"
            elif "HTTP" in banner or "html" in banner.lower():
                port_result.service = "http"
            elif "FTP" in banner:
                port_result.service = "ftp"
            elif "SMTP" in banner or "Postfix" in banner:
                port_result.service = "smtp"

        # Get TLS info for secure ports
        if port_result.port in TLS_PORTS:
            tls_info = get_tls_info(scan_result.ip, port_result.port, timeout)
            if tls_info:
                port_result.banner += f"\n[TLS: {tls_info.get('protocol', 'unknown')} " \
                                      f"| {tls_info.get('cipher', 'unknown')}]"

        done += 1
        if callback:
            callback(done, total, port_result)

        return port_result

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(fingerprint_port, p) for p in open_ports]
        for future in as_completed(futures):
            try:
                future.result()
            except Exception:
                pass

    return scan_result
