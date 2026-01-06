#!/usr/bin/env python3
"""
SOC Log Generator - Creates Realistic Authentication Logs
Generates both normal activity and brute force attack patterns
"""

import random
from datetime import datetime, timedelta
import sys

# Realistic IP pools
LEGITIMATE_IPS = [
    "192.168.1.100", "192.168.1.101", "192.168.1.102",
    "10.0.0.15", "10.0.0.20", "10.0.0.25"
]

ATTACKER_IPS = [
    "203.0.113.45",    # Documented test IP
    "198.51.100.88",   # Documented test IP
    "185.220.101.52",  # Simulated Tor exit node
    "91.134.255.231",  # Simulated attacker
    "45.142.213.100",  # Simulated attacker
]

LEGITIMATE_USERS = ["admin", "developer", "analyst", "engineer", "manager"]
ATTACKER_TARGETS = ["root", "admin", "administrator", "user", "guest"]

# Attack patterns
ATTACK_INTENSITY = {
    "low": (5, 8),      # 5-8 attempts
    "medium": (10, 15),  # 10-15 attempts
    "high": (20, 30),    # 20-30 attempts
    "critical": (35, 50) # 35-50 attempts
}

def generate_timestamp(base_time, minutes_offset):
    """Generate a log timestamp"""
    timestamp = base_time + timedelta(minutes=minutes_offset)
    return timestamp.strftime("%b %d %H:%M:%S")

def generate_failed_login(ip, username, timestamp, hostname="server01"):
    """Generate a failed login attempt"""
    patterns = [
        f"{timestamp} {hostname} sshd[{random.randint(1000, 9999)}]: Failed password for {username} from {ip} port {random.randint(40000, 65000)} ssh2",
        f"{timestamp} {hostname} sshd[{random.randint(1000, 9999)}]: authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip} user={username}",
        f"{timestamp} {hostname} sshd[{random.randint(1000, 9999)}]: Invalid user {username} from {ip} port {random.randint(40000, 65000)}",
        f"{timestamp} {hostname} sshd[{random.randint(1000, 9999)}]: Failed password for invalid user {username} from {ip} port {random.randint(40000, 65000)} ssh2",
    ]
    return random.choice(patterns)

def generate_successful_login(ip, username, timestamp, hostname="server01"):
    """Generate a successful login"""
    return f"{timestamp} {hostname} sshd[{random.randint(1000, 9999)}]: Accepted password for {username} from {ip} port {random.randint(40000, 65000)} ssh2"

def generate_normal_activity(base_time, duration_minutes=60):
    """Generate normal authentication activity"""
    logs = []
    current_offset = 0
    
    while current_offset < duration_minutes:
        # Legitimate logins with occasional failures
        if random.random() < 0.8:  # 80% success rate
            ip = random.choice(LEGITIMATE_IPS)
            user = random.choice(LEGITIMATE_USERS)
            timestamp = generate_timestamp(base_time, current_offset)
            logs.append(generate_successful_login(ip, user, timestamp))
        else:
            ip = random.choice(LEGITIMATE_IPS)
            user = random.choice(LEGITIMATE_USERS)
            timestamp = generate_timestamp(base_time, current_offset)
            logs.append(generate_failed_login(ip, user, timestamp))
        
        current_offset += random.randint(2, 8)  # Random intervals
    
    return logs

def generate_brute_force_attack(base_time, attacker_ip, target_user, 
                                intensity="medium", start_offset=0):
    """Generate a brute force attack pattern"""
    logs = []
    min_attempts, max_attempts = ATTACK_INTENSITY[intensity]
    num_attempts = random.randint(min_attempts, max_attempts)
    
    current_offset = start_offset
    
    for i in range(num_attempts):
        timestamp = generate_timestamp(base_time, current_offset)
        logs.append(generate_failed_login(attacker_ip, target_user, timestamp))
        
        # Vary timing - attackers may pause
        if random.random() < 0.7:
            current_offset += random.uniform(0.05, 0.5)  # Fast attempts
        else:
            current_offset += random.randint(1, 3)  # Slower attempts
    
    return logs

def generate_comprehensive_logs(output_file, scenario="mixed"):
    """Generate comprehensive log file with various scenarios"""
    
    print(f"[*] Generating {scenario} authentication logs...")
    
    base_time = datetime.now() - timedelta(hours=2)
    all_logs = []
    
    if scenario == "normal":
        # Only normal activity
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=120))
        
    elif scenario == "attack":
        # Heavy attack scenario
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=30))
        
        # Multiple brute force attacks
        all_logs.extend(generate_brute_force_attack(
            base_time, ATTACKER_IPS[0], "root", "critical", start_offset=35
        ))
        all_logs.extend(generate_brute_force_attack(
            base_time, ATTACKER_IPS[1], "admin", "high", start_offset=40
        ))
        all_logs.extend(generate_brute_force_attack(
            base_time, ATTACKER_IPS[2], "user", "medium", start_offset=45
        ))
        
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=50))
        
    else:  # mixed (default)
        # Realistic mix of normal activity and attacks
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=30))
        
        # Low-intensity attack
        all_logs.extend(generate_brute_force_attack(
            base_time, ATTACKER_IPS[0], "root", "low", start_offset=35
        ))
        
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=20))
        
        # Medium-intensity attack
        all_logs.extend(generate_brute_force_attack(
            base_time, ATTACKER_IPS[1], "admin", "medium", start_offset=60
        ))
        
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=30))
        
        # High-intensity attack
        all_logs.extend(generate_brute_force_attack(
            base_time, ATTACKER_IPS[2], "administrator", "high", start_offset=95
        ))
        
        all_logs.extend(generate_normal_activity(base_time, duration_minutes=25))
    
    # Sort logs by timestamp (approximate)
    all_logs.sort()
    
    # Write to file
    with open(output_file, 'w') as f:
        for log in all_logs:
            f.write(log + '\n')
    
    print(f"[+] Generated {len(all_logs)} log entries")
    print(f"[+] Saved to: {output_file}")
    
    # Statistics
    failed_count = sum(1 for log in all_logs if "Failed" in log or "Invalid" in log or "authentication failure" in log)
    success_count = sum(1 for log in all_logs if "Accepted" in log)
    
    print(f"\n[*] Log Statistics:")
    print(f"    - Total entries: {len(all_logs)}")
    print(f"    - Failed attempts: {failed_count}")
    print(f"    - Successful logins: {success_count}")
    print(f"    - Failure rate: {(failed_count/len(all_logs)*100):.1f}%")

if __name__ == "__main__":
    scenario = "mixed"
    if len(sys.argv) > 1:
        scenario = sys.argv[1]
    
    if scenario not in ["normal", "attack", "mixed"]:
        print("Usage: python3 log_generator.py [normal|attack|mixed]")
        sys.exit(1)
    
    output_file = f"logs/auth_{scenario}.log"
    generate_comprehensive_logs(output_file, scenario)
