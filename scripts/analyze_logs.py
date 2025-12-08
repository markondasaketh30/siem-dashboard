#!/usr/bin/env python3
"""
SIEM Log Analysis Tool
Author: Markonda Saketh
Description: Comprehensive log analysis and threat detection for SIEM dashboard
"""

import json
import re
import sys
import argparse
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from pathlib import Path

class LogAnalyzer:
    """Enterprise log analyzer for security events"""

    SEVERITY_LEVELS = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}

    ATTACK_PATTERNS = {
        'sql_injection': [
            r"union\s+select", r"'\s*or\s*'?1", r"--\s*$", r";\s*drop\s+table",
            r"exec\s*\(", r"xp_cmdshell", r"information_schema"
        ],
        'xss': [
            r"<script", r"javascript:", r"onerror\s*=", r"onload\s*=",
            r"<iframe", r"<svg.*onload"
        ],
        'lfi': [
            r"\.\./", r"/etc/passwd", r"/etc/shadow", r"\.\.\\",
            r"proc/self", r"/var/log"
        ],
        'rce': [
            r";\s*(cat|ls|id|whoami|wget|curl)", r"\|\s*bash", r"`.*`",
            r"\$\(.*\)", r"system\s*\(", r"exec\s*\("
        ],
        'brute_force': [
            r"failed.*password", r"authentication failure", r"invalid user",
            r"failed login", r"access denied"
        ]
    }

    def __init__(self, log_path=None):
        self.log_path = log_path
        self.events = []
        self.alerts = []
        self.stats = defaultdict(int)

    def parse_syslog(self, line):
        """Parse syslog format"""
        pattern = r'^(\w+\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s*(.*)$'
        match = re.match(pattern, line)
        if match:
            return {
                'timestamp': match.group(1),
                'host': match.group(2),
                'service': match.group(3),
                'message': match.group(4),
                'raw': line
            }
        return None

    def parse_apache(self, line):
        """Parse Apache/Nginx access log"""
        pattern = r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+)'
        match = re.match(pattern, line)
        if match:
            return {
                'ip': match.group(1),
                'timestamp': match.group(2),
                'request': match.group(3),
                'status': int(match.group(4)),
                'size': int(match.group(5)),
                'raw': line
            }
        return None

    def parse_json(self, line):
        """Parse JSON formatted logs"""
        try:
            return json.loads(line)
        except:
            return None

    def detect_threats(self, event):
        """Detect threats in event"""
        threats = []
        content = str(event.get('message', '') or event.get('request', '') or event.get('raw', ''))
        content_lower = content.lower()

        for attack_type, patterns in self.ATTACK_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, content_lower, re.IGNORECASE):
                    threats.append({
                        'type': attack_type,
                        'pattern': pattern,
                        'severity': 'high' if attack_type in ['sql_injection', 'rce'] else 'medium',
                        'event': event
                    })
                    break
        return threats

    def analyze_file(self, filepath):
        """Analyze log file"""
        print(f"[*] Analyzing: {filepath}")

        with open(filepath, 'r', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue

                # Try different parsers
                event = self.parse_json(line) or self.parse_apache(line) or self.parse_syslog(line)

                if event:
                    event['line_num'] = line_num
                    event['source_file'] = str(filepath)
                    self.events.append(event)

                    # Detect threats
                    threats = self.detect_threats(event)
                    self.alerts.extend(threats)

                    # Update stats
                    self.stats['total_events'] += 1
                    if 'ip' in event:
                        self.stats[f"ip_{event['ip']}"] += 1
                    if 'status' in event:
                        self.stats[f"status_{event['status']}"] += 1

        return len(self.events)

    def get_top_ips(self, n=10):
        """Get top source IPs"""
        ip_counts = Counter()
        for event in self.events:
            if 'ip' in event:
                ip_counts[event['ip']] += 1
        return ip_counts.most_common(n)

    def get_attack_summary(self):
        """Get attack summary by type"""
        attack_counts = Counter()
        for alert in self.alerts:
            attack_counts[alert['type']] += 1
        return dict(attack_counts)

    def generate_report(self, output_format='text'):
        """Generate analysis report"""
        report = {
            'timestamp': datetime.now().isoformat(),
            'total_events': len(self.events),
            'total_alerts': len(self.alerts),
            'top_ips': self.get_top_ips(),
            'attack_summary': self.get_attack_summary(),
            'critical_alerts': [a for a in self.alerts if a['severity'] == 'high'][:20]
        }

        if output_format == 'json':
            return json.dumps(report, indent=2, default=str)

        # Text format
        lines = [
            "=" * 60,
            "SIEM LOG ANALYSIS REPORT",
            f"Generated: {report['timestamp']}",
            "=" * 60,
            f"\nTotal Events Analyzed: {report['total_events']}",
            f"Total Alerts Generated: {report['total_alerts']}",
            "\n--- TOP SOURCE IPs ---"
        ]

        for ip, count in report['top_ips']:
            lines.append(f"  {ip}: {count} requests")

        lines.append("\n--- ATTACK SUMMARY ---")
        for attack_type, count in report['attack_summary'].items():
            lines.append(f"  {attack_type}: {count}")

        lines.append("\n--- CRITICAL ALERTS (Top 10) ---")
        for alert in report['critical_alerts'][:10]:
            lines.append(f"  [{alert['severity'].upper()}] {alert['type']}")

        return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description='SIEM Log Analyzer')
    parser.add_argument('logfile', nargs='?', help='Log file to analyze')
    parser.add_argument('-d', '--directory', help='Analyze all logs in directory')
    parser.add_argument('-o', '--output', choices=['text', 'json'], default='text')
    parser.add_argument('--demo', action='store_true', help='Run demo analysis')
    args = parser.parse_args()

    analyzer = LogAnalyzer()

    if args.demo:
        # Demo mode with sample data
        sample_events = [
            '192.168.1.100 - - [08/Dec/2024:10:15:30 +0000] "GET /admin?id=1 UNION SELECT * FROM users-- HTTP/1.1" 200 1234',
            '10.0.0.50 - - [08/Dec/2024:10:16:00 +0000] "GET /page?q=<script>alert(1)</script> HTTP/1.1" 200 500',
            'Dec  8 10:17:00 server sshd[1234]: Failed password for invalid user admin from 192.168.1.200 port 22 ssh2',
            '192.168.1.100 - - [08/Dec/2024:10:18:00 +0000] "GET /etc/passwd HTTP/1.1" 404 0',
        ]

        for line in sample_events:
            event = analyzer.parse_apache(line) or analyzer.parse_syslog(line)
            if event:
                analyzer.events.append(event)
                analyzer.alerts.extend(analyzer.detect_threats(event))

        print(analyzer.generate_report(args.output))
        return

    if args.logfile:
        analyzer.analyze_file(args.logfile)
    elif args.directory:
        for logfile in Path(args.directory).glob('**/*.log'):
            analyzer.analyze_file(logfile)
    else:
        parser.print_help()
        return

    print(analyzer.generate_report(args.output))


if __name__ == '__main__':
    main()
