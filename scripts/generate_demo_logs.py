#!/usr/bin/env python3
"""
Demo data generator for SIEM Dashboard
Creates realistic security event data for testing and demonstration purposes
"""

import json
import random
from datetime import datetime, timedelta
from ipaddress import IPv4Address
import hashlib

class SecurityEventGenerator:
    def __init__(self):
        self.usernames = ['admin', 'root', 'user', 'test', 'guest', 'operator', 'developer']
        self.ip_addresses = [str(IPv4Address(random.randint(1, 255**4))) for _ in range(100)]
        self.event_types = ['failed_login', 'successful_login', 'privilege_escalation', 
                          'malware_detection', 'network_attack', 'system_error']
        self.services = ['ssh', 'ftp', 'http', 'https', 'smtp', 'mysql', 'postgresql']
        self.countries = ['US', 'CN', 'RU', 'BR', 'IN', 'DE', 'FR', 'GB', 'JP', 'AU']
        
    def generate_event(self, event_type=None):
        """Generate a single security event"""
        if not event_type:
            event_type = random.choice(self.event_types)
        
        event = {
            'timestamp': (datetime.now() - timedelta(minutes=random.randint(0, 1440))).isoformat(),
            'event_type': event_type,
            'source_ip': random.choice(self.ip_addresses),
            'username': random.choice(self.usernames),
            'service': random.choice(self.services),
            'country': random.choice(self.countries),
            'severity': random.choice(['low', 'medium', 'high', 'critical']),
            'status': random.choice(['success', 'failure', 'blocked'])
        }
        
        # Add event-specific fields
        if event_type == 'failed_login':
            event['failure_reason'] = random.choice(['invalid_password', 'account_locked', 'unknown_user'])
            event['attempts'] = random.randint(1, 10)
        elif event_type == 'malware_detection':
            event['malware_family'] = random.choice(['Zeus', 'Emotet', 'WannaCry', 'TrickBot'])
            event['file_hash'] = hashlib.md5(f"malware_{random.randint(1000, 9999)}".encode()).hexdigest()
        elif event_type == 'network_attack':
            event['attack_type'] = random.choice(['port_scan', 'ddos', 'sql_injection', 'xss'])
            event['target_port'] = random.randint(1, 65535)
        
        return event
    
    def generate_events(self, count=1000):
        """Generate multiple security events"""
        events = []
        for _ in range(count):
            events.append(self.generate_event())
        return events
    
    def save_to_file(self, events, filename):
        """Save events to JSON file"""
        with open(filename, 'w') as f:
            json.dump(events, f, indent=2)
        print(f"Generated {len(events)} events in {filename}")

def main():
    generator = SecurityEventGenerator()
    
    # Generate different types of demo data
    print("Generating demo security events...")
    
    # General security events
    events = generator.generate_events(1000)
    generator.save_to_file(events, 'demo_security_events.json')
    
    # Failed login events (for brute force demo)
    failed_logins = []
    for _ in range(100):
        event = generator.generate_event('failed_login')
        failed_logins.append(event)
    generator.save_to_file(failed_logins, 'demo_failed_logins.json')
    
    # Malware detection events
    malware_events = []
    for _ in range(50):
        event = generator.generate_event('malware_detection')
        malware_events.append(event)
    generator.save_to_file(malware_events, 'demo_malware_events.json')
    
    # Network attack events
    network_attacks = []
    for _ in range(75):
        event = generator.generate_event('network_attack')
        network_attacks.append(event)
    generator.save_to_file(network_attacks, 'demo_network_attacks.json')
    
    print("Demo data generation complete!")

if __name__ == '__main__':
    main()