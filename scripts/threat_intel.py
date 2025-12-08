#!/usr/bin/env python3
"""
Threat Intelligence Integration
Author: Markonda Saketh
Description: IOC checking and threat feed integration
"""

import json
import hashlib
import re
import sys
from datetime import datetime
from collections import defaultdict

class ThreatIntel:
    """Threat Intelligence manager"""

    # Sample malicious indicators (in production, load from threat feeds)
    MALICIOUS_IPS = {
        '185.220.101.1', '185.220.101.2', '45.33.32.156',
        '198.51.100.1', '203.0.113.50'
    }

    MALICIOUS_DOMAINS = {
        'malware.com', 'phishing-site.net', 'c2-server.xyz',
        'evil-domain.tk', 'badactor.top'
    }

    MALICIOUS_HASHES = {
        'd41d8cd98f00b204e9800998ecf8427e',  # Empty file MD5
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'  # Empty SHA256
    }

    SUSPICIOUS_PORTS = {4444, 5555, 6666, 31337, 12345, 23456}

    def __init__(self):
        self.matches = []
        self.stats = defaultdict(int)

    def check_ip(self, ip):
        """Check IP against threat feeds"""
        if ip in self.MALICIOUS_IPS:
            return {'type': 'malicious_ip', 'indicator': ip, 'severity': 'critical'}

        # Check for Tor exit nodes pattern
        if ip.startswith('185.220.') or ip.startswith('45.33.'):
            return {'type': 'suspicious_ip', 'indicator': ip, 'severity': 'medium'}
        return None

    def check_domain(self, domain):
        """Check domain against threat feeds"""
        domain_lower = domain.lower()

        if domain_lower in self.MALICIOUS_DOMAINS:
            return {'type': 'malicious_domain', 'indicator': domain, 'severity': 'critical'}

        # Check for DGA-like patterns
        if re.match(r'^[a-z0-9]{20,}\.(com|net|xyz|tk)$', domain_lower):
            return {'type': 'dga_domain', 'indicator': domain, 'severity': 'high'}

        # Suspicious TLDs
        if domain_lower.endswith(('.tk', '.xyz', '.top', '.buzz')):
            return {'type': 'suspicious_tld', 'indicator': domain, 'severity': 'low'}
        return None

    def check_hash(self, file_hash):
        """Check file hash against threat feeds"""
        hash_lower = file_hash.lower()
        if hash_lower in self.MALICIOUS_HASHES:
            return {'type': 'malicious_hash', 'indicator': file_hash, 'severity': 'critical'}
        return None

    def check_url(self, url):
        """Check URL for malicious patterns"""
        url_lower = url.lower()

        # Check for common malicious patterns
        patterns = [
            (r'\.exe\?', 'executable_download'),
            (r'\.php\?.*=.*http', 'rfi_attempt'),
            (r'base64,', 'encoded_payload'),
            (r'/wp-admin.*\.php', 'wordpress_exploit'),
        ]

        for pattern, threat_type in patterns:
            if re.search(pattern, url_lower):
                return {'type': threat_type, 'indicator': url, 'severity': 'high'}
        return None

    def analyze_log_entry(self, entry):
        """Analyze log entry for IOCs"""
        results = []

        # Extract and check IPs
        ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', str(entry))
        for ip in ips:
            result = self.check_ip(ip)
            if result:
                results.append(result)

        # Extract and check domains
        domains = re.findall(r'\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}\b', str(entry))
        for domain in domains:
            result = self.check_domain(domain)
            if result:
                results.append(result)

        # Extract and check hashes
        hashes = re.findall(r'\b[a-fA-F0-9]{32,64}\b', str(entry))
        for h in hashes:
            result = self.check_hash(h)
            if result:
                results.append(result)

        return results

    def generate_report(self):
        """Generate threat intelligence report"""
        return {
            'timestamp': datetime.now().isoformat(),
            'total_matches': len(self.matches),
            'matches_by_type': dict(self.stats),
            'critical_findings': [m for m in self.matches if m['severity'] == 'critical']
        }


def main():
    """Demo threat intel checking"""
    ti = ThreatIntel()

    # Demo data
    test_entries = [
        "Connection from 185.220.101.1 to internal server",
        "DNS query for malware.com detected",
        "User visited http://evil-domain.tk/payload.exe?id=123",
        "File hash: d41d8cd98f00b204e9800998ecf8427e detected",
        "Normal traffic from 192.168.1.1"
    ]

    print("=" * 50)
    print("THREAT INTELLIGENCE ANALYSIS")
    print("=" * 50)

    for entry in test_entries:
        print(f"\n[*] Checking: {entry[:50]}...")
        results = ti.analyze_log_entry(entry)

        if results:
            for r in results:
                print(f"  [!] {r['severity'].upper()}: {r['type']} - {r['indicator']}")
                ti.matches.append(r)
                ti.stats[r['type']] += 1
        else:
            print("  [OK] No threats detected")

    print("\n" + "=" * 50)
    print("SUMMARY")
    print("=" * 50)
    report = ti.generate_report()
    print(f"Total Matches: {report['total_matches']}")
    print(f"Critical Findings: {len(report['critical_findings'])}")


if __name__ == '__main__':
    main()
