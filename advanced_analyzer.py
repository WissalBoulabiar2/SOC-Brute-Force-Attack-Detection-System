#!/usr/bin/env python3
"""
Advanced SOC Analysis Tool - Python Implementation
Provides detailed analysis, visualization, and reporting capabilities
"""

import re
import json
from datetime import datetime
from collections import defaultdict, Counter
import sys

class BruteForceAnalyzer:
    """Advanced brute force attack analyzer"""
    
    def __init__(self, threshold=5, time_window=300):
        self.threshold = threshold
        self.time_window = time_window
        self.attack_patterns = defaultdict(lambda: {
            'attempts': 0,
            'usernames': set(),
            'timestamps': [],
            'severity': 'LOW'
        })
        self.statistics = {
            'total_logs': 0,
            'failed_attempts': 0,
            'successful_logins': 0,
            'unique_ips': set(),
            'unique_usernames': set(),
            'alerts': []
        }
    
    def parse_log_line(self, line):
        """Parse a single log line and extract relevant information"""
        self.statistics['total_logs'] += 1
        
        # Detect failed attempts
        failed_patterns = [
            r'Failed password for (?:invalid user )?(\w+) from ([\d\.]+)',
            r'authentication failure.*rhost=([\d\.]+).*user=(\w+)',
            r'Invalid user (\w+) from ([\d\.]+)'
        ]
        
        for pattern in failed_patterns:
            match = re.search(pattern, line)
            if match:
                if 'from' in pattern:
                    username, ip = match.groups()
                else:
                    ip, username = match.groups()
                
                self.statistics['failed_attempts'] += 1
                self.statistics['unique_ips'].add(ip)
                self.statistics['unique_usernames'].add(username)
                
                # Update attack pattern
                self.attack_patterns[ip]['attempts'] += 1
                self.attack_patterns[ip]['usernames'].add(username)
                self.attack_patterns[ip]['timestamps'].append(datetime.now())
                
                # Update severity
                attempts = self.attack_patterns[ip]['attempts']
                if attempts >= 20:
                    self.attack_patterns[ip]['severity'] = 'CRITICAL'
                elif attempts >= 10:
                    self.attack_patterns[ip]['severity'] = 'HIGH'
                elif attempts >= 5:
                    self.attack_patterns[ip]['severity'] = 'MEDIUM'
                
                return True
        
        # Detect successful logins
        if 'Accepted password' in line:
            self.statistics['successful_logins'] += 1
            match = re.search(r'for (\w+) from ([\d\.]+)', line)
            if match:
                username, ip = match.groups()
                self.statistics['unique_usernames'].add(username)
        
        return False
    
    def detect_attacks(self):
        """Detect and classify brute force attacks"""
        for ip, data in self.attack_patterns.items():
            if data['attempts'] >= self.threshold:
                alert = {
                    'ip': ip,
                    'attempts': data['attempts'],
                    'usernames': list(data['usernames']),
                    'severity': data['severity'],
                    'first_seen': min(data['timestamps']).strftime('%Y-%m-%d %H:%M:%S'),
                    'last_seen': max(data['timestamps']).strftime('%Y-%m-%d %H:%M:%S')
                }
                self.statistics['alerts'].append(alert)
        
        # Sort alerts by severity and attempts
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        self.statistics['alerts'].sort(
            key=lambda x: (severity_order[x['severity']], -x['attempts'])
        )
    
    def generate_report(self):
        """Generate comprehensive analysis report"""
        report = []
        report.append("=" * 80)
        report.append("SOC BRUTE FORCE ATTACK ANALYSIS REPORT")
        report.append("=" * 80)
        report.append(f"\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        # Executive Summary
        report.append("EXECUTIVE SUMMARY")
        report.append("-" * 80)
        report.append(f"Total Log Entries Processed: {self.statistics['total_logs']}")
        report.append(f"Failed Login Attempts: {self.statistics['failed_attempts']}")
        report.append(f"Successful Logins: {self.statistics['successful_logins']}")
        report.append(f"Unique Source IPs: {len(self.statistics['unique_ips'])}")
        report.append(f"Unique Usernames Targeted: {len(self.statistics['unique_usernames'])}")
        report.append(f"Security Alerts Generated: {len(self.statistics['alerts'])}")
        
        # Alert breakdown
        severity_counts = Counter(alert['severity'] for alert in self.statistics['alerts'])
        report.append(f"\nAlerts by Severity:")
        report.append(f"  - CRITICAL: {severity_counts['CRITICAL']}")
        report.append(f"  - HIGH: {severity_counts['HIGH']}")
        report.append(f"  - MEDIUM: {severity_counts['MEDIUM']}")
        report.append(f"  - LOW: {severity_counts['LOW']}")
        
        # Detailed Alerts
        if self.statistics['alerts']:
            report.append("\n" + "=" * 80)
            report.append("DETAILED THREAT ANALYSIS")
            report.append("=" * 80)
            
            for idx, alert in enumerate(self.statistics['alerts'], 1):
                report.append(f"\n[ALERT #{idx}] - Severity: {alert['severity']}")
                report.append(f"  Source IP: {alert['ip']}")
                report.append(f"  Failed Attempts: {alert['attempts']}")
                report.append(f"  Targeted Usernames: {', '.join(alert['usernames'][:5])}")
                if len(alert['usernames']) > 5:
                    report.append(f"    (and {len(alert['usernames']) - 5} more...)")
                report.append(f"  First Detected: {alert['first_seen']}")
                report.append(f"  Last Detected: {alert['last_seen']}")
                report.append(f"  Recommended Action: {'IMMEDIATE BLOCK' if alert['severity'] in ['CRITICAL', 'HIGH'] else 'MONITOR'}")
                report.append("-" * 80)
        
        # Top Attackers
        report.append("\nTOP 10 ATTACKING IPs")
        report.append("-" * 80)
        top_attackers = sorted(
            self.attack_patterns.items(),
            key=lambda x: x[1]['attempts'],
            reverse=True
        )[:10]
        
        for idx, (ip, data) in enumerate(top_attackers, 1):
            report.append(f"{idx}. {ip}: {data['attempts']} attempts ({data['severity']})")
        
        # Most Targeted Users
        report.append("\nMOST TARGETED USERNAMES")
        report.append("-" * 80)
        username_counts = Counter()
        for data in self.attack_patterns.values():
            for username in data['usernames']:
                username_counts[username] += 1
        
        for username, count in username_counts.most_common(10):
            report.append(f"  {username}: {count} attacking IPs")
        
        # Recommendations
        report.append("\n" + "=" * 80)
        report.append("SOC ANALYST RECOMMENDATIONS")
        report.append("=" * 80)
        report.append("1. Immediately block all CRITICAL and HIGH severity IP addresses")
        report.append("2. Implement rate limiting on SSH/authentication services")
        report.append("3. Enable account lockout policies after failed attempts")
        report.append("4. Consider implementing fail2ban or similar IDS/IPS solutions")
        report.append("5. Review firewall rules and implement geo-blocking if applicable")
        report.append("6. Enable MFA for all administrative accounts")
        report.append("7. Monitor accounts with weak passwords (root, admin, etc.)")
        report.append("8. Set up automated alerting for authentication anomalies")
        
        report.append("\n" + "=" * 80)
        report.append("END OF REPORT")
        report.append("=" * 80)
        
        return "\n".join(report)
    
    def export_json(self):
        """Export findings in JSON format for SIEM integration"""
        return json.dumps({
            'scan_time': datetime.now().isoformat(),
            'statistics': {
                'total_logs': self.statistics['total_logs'],
                'failed_attempts': self.statistics['failed_attempts'],
                'successful_logins': self.statistics['successful_logins'],
                'unique_ips': len(self.statistics['unique_ips']),
                'unique_usernames': len(self.statistics['unique_usernames']),
                'total_alerts': len(self.statistics['alerts'])
            },
            'alerts': self.statistics['alerts'],
            'top_attackers': [
                {'ip': ip, 'attempts': data['attempts'], 'severity': data['severity']}
                for ip, data in sorted(
                    self.attack_patterns.items(),
                    key=lambda x: x[1]['attempts'],
                    reverse=True
                )[:20]
            ]
        }, indent=2)

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 advanced_analyzer.py <log_file>")
        sys.exit(1)
    
    log_file = sys.argv[1]
    
    print("\n" + "=" * 80)
    print("SOC ADVANCED BRUTE FORCE ANALYZER")
    print("=" * 80 + "\n")
    
    analyzer = BruteForceAnalyzer(threshold=5)
    
    print(f"[*] Processing log file: {log_file}")
    
    try:
        with open(log_file, 'r') as f:
            for line_num, line in enumerate(f, 1):
                analyzer.parse_log_line(line)
                
                if line_num % 100 == 0:
                    print(f"\r[*] Processed {line_num} log entries...", end='')
        
        print(f"\n[+] Log processing complete! Processed {line_num} entries")
        
    except FileNotFoundError:
        print(f"[!] Error: File '{log_file}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error processing log file: {e}")
        sys.exit(1)
    
    # Detect attacks
    print("[*] Analyzing attack patterns...")
    analyzer.detect_attacks()
    
    # Generate reports
    print("[*] Generating security reports...")
    
    # Text report
    report = analyzer.generate_report()
    report_file = "reports/detailed_analysis.txt"
    with open(report_file, 'w') as f:
        f.write(report)
    print(f"[+] Detailed report saved to: {report_file}")
    
    # JSON export
    json_data = analyzer.export_json()
    json_file = "reports/alerts.json"
    with open(json_file, 'w') as f:
        f.write(json_data)
    print(f"[+] JSON data exported to: {json_file}")
    
    # Print summary to console
    print("\n" + "=" * 80)
    print("QUICK SUMMARY")
    print("=" * 80)
    print(f"Alerts Generated: {len(analyzer.statistics['alerts'])}")
    
    severity_counts = Counter(alert['severity'] for alert in analyzer.statistics['alerts'])
    print(f"  - CRITICAL: {severity_counts['CRITICAL']}")
    print(f"  - HIGH: {severity_counts['HIGH']}")
    print(f"  - MEDIUM: {severity_counts['MEDIUM']}")
    print("=" * 80 + "\n")

if __name__ == "__main__":
    main()
