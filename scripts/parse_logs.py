#!/usr/bin/env python3
"""
Universal Log Parser for SIEM Systems
Supports multiple log formats and outputs structured data for analysis
"""

import json
import re
import argparse
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class LogParser:
    """Universal log parser supporting multiple formats"""
    
    def __init__(self):
        self.patterns = {
            'syslog': re.compile(
                r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
                r'(?P<hostname>\S+)\s+'
                r'(?P<process>\S+)(?:\[(?P<pid>\d+)\])?:\s*'
                r'(?P<message>.*)'
            ),
            'apache_access': re.compile(
                r'(?P<ip>\S+)\s+\S+\s+\S+\s+'
                r'\[(?P<timestamp>[^\]]+)\]\s+'
                r'"(?P<method>\S+)\s+(?P<url>\S+)\s+(?P<protocol>\S+)"\s+'
                r'(?P<status>\d+)\s+(?P<size>\S+)'
            ),
            'auth_log': re.compile(
                r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
                r'(?P<hostname>\S+)\s+'
                r'(?P<service>\S+)(?:\[(?P<pid>\d+)\])?:\s*'
                r'(?P<message>.*)'
            ),
            'windows_event': re.compile(
                r'(?P<timestamp>\d+-\d+-\d+\s+\d+:\d+:\d+)\s+'
                r'(?P<hostname>\S+)\s+'
                r'(?P<level>\w+)\s+'
                r'(?P<event_id>\d+)\s+'
                r'(?P<source>\S+)\s+'
                r'(?P<message>.*)'
            )
        }
        
        self.event_types = {
            'failed_login': ['failed login', 'authentication failure', 'invalid user'],
            'successful_login': ['accepted password', 'login successful', 'authentication success'],
            'privilege_escalation': ['sudo', 'su:', 'runas', 'privilege'],
            'malware_detection': ['malware', 'virus', 'trojan', 'quarantine'],
            'network_attack': ['attack', 'intrusion', 'breach', 'scan'],
            'system_error': ['error', 'exception', 'fault', 'panic']
        }
    
    def detect_format(self, log_line: str) -> Optional[str]:
        """Detect log format based on patterns"""
        for format_name, pattern in self.patterns.items():
            if pattern.match(log_line):
                return format_name
        return None
    
    def parse_log_line(self, log_line: str, log_format: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Parse a single log line"""
        if not log_format:
            log_format = self.detect_format(log_line)
        
        if not log_format:
            logger.warning(f"Unknown log format: {log_line[:100]}...")
            return None
        
        pattern = self.patterns[log_format]
        match = pattern.match(log_line)
        
        if not match:
            logger.warning(f"Failed to parse {log_format} log: {log_line[:100]}...")
            return None
        
        parsed_data = match.groupdict()
        
        # Add metadata
        parsed_data['log_format'] = log_format
        parsed_data['parsed_timestamp'] = datetime.now().isoformat()
        
        # Classify event type
        parsed_data['event_type'] = self.classify_event(parsed_data.get('message', ''))
        
        # Extract additional fields
        self.extract_additional_fields(parsed_data)
        
        return parsed_data
    
    def classify_event(self, message: str) -> str:
        """Classify event type based on message content"""
        message_lower = message.lower()
        
        for event_type, keywords in self.event_types.items():
            if any(keyword in message_lower for keyword in keywords):
                return event_type
        
        return 'unknown'
    
    def extract_additional_fields(self, parsed_data: Dict[str, Any]) -> None:
        """Extract additional fields from parsed data"""
        message = parsed_data.get('message', '')
        
        # Extract IP addresses
        ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        ips = ip_pattern.findall(message)
        if ips:
            parsed_data['ip_addresses'] = ips
        
        # Extract usernames
        user_pattern = re.compile(r'\buser\s+(\w+)|\b(\w+)\s+user\b', re.IGNORECASE)
        users = [match[0] or match[1] for match in user_pattern.findall(message)]
        if users:
            parsed_data['usernames'] = users
        
        # Extract file paths
        file_pattern = re.compile(r'[/\\][\w/\\.-]+\.\w+')
        files = file_pattern.findall(message)
        if files:
            parsed_data['file_paths'] = files
    
    def parse_file(self, file_path: str, log_format: Optional[str] = None) -> List[Dict[str, Any]]:
        """Parse entire log file"""
        parsed_logs = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    parsed = self.parse_log_line(line, log_format)
                    if parsed:
                        parsed['line_number'] = line_num
                        parsed['source_file'] = file_path
                        parsed_logs.append(parsed)
        
        except FileNotFoundError:
            logger.error(f"File not found: {file_path}")
        except Exception as e:
            logger.error(f"Error parsing file {file_path}: {str(e)}")
        
        return parsed_logs
    
    def generate_statistics(self, parsed_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate statistics from parsed logs"""
        stats = {
            'total_logs': len(parsed_logs),
            'event_types': {},
            'log_formats': {},
            'top_ips': {},
            'top_users': {},
            'time_range': {}
        }
        
        # Count event types
        for log in parsed_logs:
            event_type = log.get('event_type', 'unknown')
            stats['event_types'][event_type] = stats['event_types'].get(event_type, 0) + 1
            
            log_format = log.get('log_format', 'unknown')
            stats['log_formats'][log_format] = stats['log_formats'].get(log_format, 0) + 1
        
        # Count top IPs
        ip_counts = {}
        for log in parsed_logs:
            ips = log.get('ip_addresses', [])
            for ip in ips:
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
        
        stats['top_ips'] = dict(sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10])
        
        # Count top users
        user_counts = {}
        for log in parsed_logs:
            users = log.get('usernames', [])
            for user in users:
                user_counts[user] = user_counts.get(user, 0) + 1
        
        stats['top_users'] = dict(sorted(user_counts.items(), key=lambda x: x[1], reverse=True)[:10])
        
        return stats
    
    def export_results(self, parsed_logs: List[Dict[str, Any]], output_file: str, format: str = 'json') -> None:
        """Export parsed logs to file"""
        try:
            if format.lower() == 'json':
                with open(output_file, 'w') as f:
                    json.dump(parsed_logs, f, indent=2, default=str)
            
            elif format.lower() == 'csv':
                import csv
                if parsed_logs:
                    with open(output_file, 'w', newline='') as f:
                        writer = csv.DictWriter(f, fieldnames=parsed_logs[0].keys())
                        writer.writeheader()
                        writer.writerows(parsed_logs)
            
            logger.info(f"Results exported to {output_file}")
        
        except Exception as e:
            logger.error(f"Error exporting results: {str(e)}")

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='Universal Log Parser for SIEM Systems')
    parser.add_argument('--source', required=True, help='Source file or directory')
    parser.add_argument('--format', choices=['syslog', 'apache_access', 'auth_log', 'windows_event', 'auto'], 
                       default='auto', help='Log format (default: auto-detect)')
    parser.add_argument('--output', help='Output file (default: stdout)')
    parser.add_argument('--output-format', choices=['json', 'csv'], default='json', help='Output format')
    parser.add_argument('--stats', action='store_true', help='Generate statistics')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose logging')
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize parser
    log_parser = LogParser()
    
    # Parse logs
    source_path = Path(args.source)
    parsed_logs = []
    
    if source_path.is_file():
        logger.info(f"Parsing file: {source_path}")
        parsed_logs = log_parser.parse_file(str(source_path), args.format if args.format != 'auto' else None)
    
    elif source_path.is_dir():
        logger.info(f"Parsing directory: {source_path}")
        for log_file in source_path.rglob('*'):
            if log_file.is_file():
                logger.info(f"Parsing file: {log_file}")
                file_logs = log_parser.parse_file(str(log_file), args.format if args.format != 'auto' else None)
                parsed_logs.extend(file_logs)
    
    else:
        logger.error(f"Source not found: {source_path}")
        sys.exit(1)
    
    # Generate statistics if requested
    if args.stats:
        stats = log_parser.generate_statistics(parsed_logs)
        print("\n=== Log Statistics ===")
        print(f"Total logs: {stats['total_logs']}")
        print(f"Event types: {stats['event_types']}")
        print(f"Log formats: {stats['log_formats']}")
        print(f"Top IPs: {stats['top_ips']}")
        print(f"Top users: {stats['top_users']}")
    
    # Output results
    if args.output:
        log_parser.export_results(parsed_logs, args.output, args.output_format)
    else:
        print(json.dumps(parsed_logs, indent=2, default=str))
    
    # Print summary
    print(f"\nParsed {len(parsed_logs)} log entries", file=sys.stderr)

if __name__ == '__main__':
    main()
