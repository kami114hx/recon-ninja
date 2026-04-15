"""
Unit tests for ReconNinja modules.

Run with: python -m pytest tests/ -v
Or:       python tests/test_recon_ninja.py
"""

import unittest
import sys
import os

# Add parent dir to path so we can import recon_ninja
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recon_ninja.fingerprint import extract_version
from recon_ninja.scanner import PortResult, ScanResult, parse_cidr, TOP_PORTS_SHORT
from recon_ninja.cve_lookup import (
    _check_local_db, _version_to_cpe, detect_os_from_banners,
    get_recommendations, lookup_cves
)


class TestVersionExtraction(unittest.TestCase):
    """Test banner → version extraction regex patterns."""

    def test_openssh_version(self):
        banner = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13"
        self.assertEqual(extract_version(banner), "OpenSSH_6.6.1p1")

    def test_openssh_with_slash(self):
        banner = "SSH-2.0-OpenSSH/8.9p1"
        self.assertEqual(extract_version(banner), "OpenSSH/8.9p1")

    def test_apache_version(self):
        banner = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.7 (Ubuntu)"
        self.assertEqual(extract_version(banner), "Apache/2.4.7")

    def test_nginx_version(self):
        banner = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0"
        self.assertEqual(extract_version(banner), "nginx/1.18.0")

    def test_vsftpd_version(self):
        banner = "220 (vsFTPd 2.3.4)"
        self.assertEqual(extract_version(banner), "vsFTPd 2.3.4")

    def test_iis_version(self):
        banner = "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0"
        self.assertEqual(extract_version(banner), "Microsoft-IIS/10.0")

    def test_empty_banner(self):
        self.assertEqual(extract_version(""), "")

    def test_no_version_banner(self):
        self.assertEqual(extract_version("220 FTP server ready"), "")

    def test_proftpd_version(self):
        banner = "220 ProFTPD 1.3.5 Server"
        self.assertEqual(extract_version(banner), "ProFTPD 1.3.5")


class TestCPEMapping(unittest.TestCase):
    """Test version string → CPE conversion."""

    def test_openssh_cpe(self):
        cpe = _version_to_cpe("OpenSSH_6.6.1p1")
        self.assertEqual(cpe, "cpe:2.3:a:openbsd:openssh:6.6.1")

    def test_apache_cpe(self):
        cpe = _version_to_cpe("Apache/2.4.7")
        self.assertEqual(cpe, "cpe:2.3:a:apache:http_server:2.4.7")

    def test_nginx_cpe(self):
        cpe = _version_to_cpe("nginx/1.18.0")
        self.assertEqual(cpe, "cpe:2.3:a:f5:nginx:1.18.0")

    def test_vsftpd_cpe(self):
        cpe = _version_to_cpe("vsFTPd 2.3.4")
        self.assertEqual(cpe, "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4")

    def test_unknown_returns_none(self):
        self.assertIsNone(_version_to_cpe("SomeRandomService"))

    def test_no_version_number(self):
        self.assertIsNone(_version_to_cpe("OpenSSH"))


class TestLocalCVEDatabase(unittest.TestCase):
    """Test offline CVE lookup."""

    def test_openssh_6x_has_cves(self):
        cves = _check_local_db("OpenSSH_6.6.1p1")
        self.assertGreater(len(cves), 0)
        cve_ids = [c.cve_id for c in cves]
        self.assertIn("CVE-2016-0777", cve_ids)

    def test_vsftpd_234_backdoor(self):
        cves = _check_local_db("vsFTPd 2.3.4")
        self.assertEqual(len(cves), 1)
        self.assertEqual(cves[0].cve_id, "CVE-2011-2523")
        self.assertEqual(cves[0].cvss_score, 10.0)

    def test_apache_247_has_cves(self):
        cves = _check_local_db("Apache/2.4.7")
        self.assertGreater(len(cves), 0)

    def test_unknown_service_empty(self):
        cves = _check_local_db("SomeRandomServer/1.0")
        self.assertEqual(len(cves), 0)

    def test_cve_lookup_no_api(self):
        """Test lookup_cves with API disabled."""
        port = PortResult(port=22, state="open", service="ssh",
                          version="OpenSSH_6.6.1p1")
        cves = lookup_cves(port, use_api=False)
        self.assertGreater(len(cves), 0)


class TestOSDetection(unittest.TestCase):
    """Test OS fingerprinting from banners."""

    def test_ubuntu_from_ssh(self):
        result = ScanResult(target="test", ip="1.2.3.4", scan_type="connect")
        result.ports = [
            PortResult(port=22, state="open", service="ssh",
                       banner="SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13")
        ]
        os_hint = detect_os_from_banners(result)
        self.assertIn("Ubuntu", os_hint)

    def test_debian_from_banner(self):
        result = ScanResult(target="test", ip="1.2.3.4", scan_type="connect")
        result.ports = [
            PortResult(port=22, state="open", service="ssh",
                       banner="SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1")
        ]
        os_hint = detect_os_from_banners(result)
        self.assertIn("Debian", os_hint)

    def test_no_os_hint(self):
        result = ScanResult(target="test", ip="1.2.3.4", scan_type="connect")
        result.ports = [
            PortResult(port=80, state="open", service="http", banner="")
        ]
        os_hint = detect_os_from_banners(result)
        self.assertIsNone(os_hint)


class TestCIDRParsing(unittest.TestCase):
    """Test CIDR notation parsing."""

    def test_single_ip(self):
        hosts = parse_cidr("192.168.1.1")
        self.assertEqual(hosts, ["192.168.1.1"])

    def test_cidr_24(self):
        hosts = parse_cidr("192.168.1.0/24")
        self.assertEqual(len(hosts), 254)  # .1 to .254
        self.assertIn("192.168.1.1", hosts)
        self.assertIn("192.168.1.254", hosts)
        self.assertNotIn("192.168.1.0", hosts)  # network address
        self.assertNotIn("192.168.1.255", hosts)  # broadcast

    def test_cidr_30(self):
        hosts = parse_cidr("10.0.0.0/30")
        self.assertEqual(len(hosts), 2)  # .1 and .2

    def test_cidr_32(self):
        hosts = parse_cidr("10.0.0.5/32")
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0], "10.0.0.5")

    def test_hostname_passthrough(self):
        hosts = parse_cidr("scanme.nmap.org")
        self.assertEqual(hosts, ["scanme.nmap.org"])


class TestPortParsing(unittest.TestCase):
    """Test port specification parsing."""

    def test_single_port(self):
        # Import parse_ports from main
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from main import parse_ports
        self.assertEqual(parse_ports("80"), [80])

    def test_port_range(self):
        from main import parse_ports
        ports = parse_ports("20-25")
        self.assertEqual(ports, [20, 21, 22, 23, 24, 25])

    def test_comma_separated(self):
        from main import parse_ports
        ports = parse_ports("22,80,443")
        self.assertEqual(ports, [22, 80, 443])

    def test_mixed(self):
        from main import parse_ports
        ports = parse_ports("22,80,8000-8002")
        self.assertEqual(ports, [22, 80, 8000, 8001, 8002])

    def test_invalid_range(self):
        from main import parse_ports
        with self.assertRaises(ValueError):
            parse_ports("80-70")  # start > end

    def test_invalid_port(self):
        from main import parse_ports
        with self.assertRaises(ValueError):
            parse_ports("99999")


class TestRecommendations(unittest.TestCase):
    """Test automatic recommendation generation."""

    def test_ssh_with_cves_gets_upgrade_rec(self):
        result = ScanResult(target="test", ip="1.2.3.4", scan_type="connect")
        result.ports = [
            PortResult(port=22, state="open", service="ssh",
                       version="OpenSSH_6.6.1p1",
                       cves=[{"cve_id": "CVE-2016-0777", "severity": "HIGH",
                              "cvss_score": 6.5, "description": "test",
                              "published": "2016-01-14", "references": []}])
        ]
        recs = get_recommendations(result)
        rec_texts = [r["recommendation"] for r in recs]
        self.assertTrue(any("Upgrade" in r or "upgrade" in r for r in rec_texts))

    def test_http_gets_tls_rec(self):
        result = ScanResult(target="test", ip="1.2.3.4", scan_type="connect")
        result.ports = [
            PortResult(port=80, state="open", service="http", version="")
        ]
        recs = get_recommendations(result)
        rec_texts = [r["recommendation"] for r in recs]
        self.assertTrue(any("HTTPS" in r or "TLS" in r for r in rec_texts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
