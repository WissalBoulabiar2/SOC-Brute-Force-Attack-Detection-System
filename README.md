# SOC Brute Force Attack Detection System

![C](https://img.shields.io/badge/C-11-blue.svg)
![Python](https://img.shields.io/badge/Python-3.8+-green.svg)
![Security](https://img.shields.io/badge/Security-SOC-red.svg)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

A comprehensive Security Operations Center (SOC) style cybersecurity project that simulates real-world SOC analyst workflows for detecting and analyzing brute force authentication attacks.

## Project Overview

This project demonstrates professional SOC capabilities by:
- **Parsing Linux authentication logs** for suspicious activity
- **Detecting brute force attacks** using pattern recognition
- **Classifying threats** by severity (LOW, MEDIUM, HIGH, CRITICAL)
- **Generating security alerts** with detailed attack information
- **Producing comprehensive reports** for incident response

### Key Features

**Multi-Language Implementation**
- Core detection engine in **C** for performance
- Advanced analysis toolkit in **Python** for flexibility
- Realistic log generator for testing scenarios

**Real SOC Workflows**
- Log ingestion and parsing
- Pattern recognition and correlation
- Threat classification and severity scoring
- Alert generation and reporting
- Incident documentation

**Production-Ready Architecture**
- Efficient hash table data structures
- Configurable detection thresholds
- Extensible alert mechanisms
- JSON export for SIEM integration

## Technical Architecture

### Core Components

```
soc-brute-force-detection/
├── src/
│   ├── brute_force_detector.c    # Main C detection engine
│   ├── log_generator.py          # Realistic log generator
│   └── advanced_analyzer.py      # Python analysis toolkit
├── logs/                         # Authentication logs
├── reports/                      # Generated alerts and reports
├── docs/                         # Documentation
└── Makefile                      # Build automation
```

### Detection Algorithm

1. **Log Parsing**: Extract IP addresses, usernames, timestamps, and authentication status
2. **Pattern Tracking**: Use hash table to track failed attempts per IP
3. **Threshold Analysis**: Flag IPs exceeding failure thresholds
4. **Severity Classification**:
   - **MEDIUM**: 5-9 failed attempts
   - **HIGH**: 10-19 failed attempts
   - **CRITICAL**: 20+ failed attempts
5. **Alert Generation**: Create detailed security alerts with recommendations

## Detection Capabilities

### Attack Patterns Detected

- **SSH Brute Force**: Repeated failed SSH authentication
- **Invalid Users**: Attempts to access non-existent accounts
- **Credential Stuffing**: Multiple username attempts from single IP
- **Distributed Attacks**: Coordinated attacks from multiple sources
- **Time-Based Analysis**: Attack velocity and persistence

### Alert Information

Each alert includes:
- Source IP address
- Number of failed attempts
- Targeted usernames
- First and last seen timestamps
- Severity classification
- Recommended response actions

## Quick Start

### Prerequisites

- GCC compiler (C11 or later)
- Python 3.8+
- Make utility

### Installation

```bash
# Clone or download the project
cd soc-brute-force-detection

# Build the project
make build
```

### Running the Demo

```bash
# Full demonstration workflow
make demo
```

This will:
1. Compile the C detector
2. Generate sample authentication logs
3. Run detection analysis
4. Generate comprehensive reports

## Usage Guide

### 1. Generate Sample Logs

```bash
# Generate logs with different scenarios
make generate-logs

# Or manually with specific scenarios:
python3 src/log_generator.py normal   # Only legitimate traffic
python3 src/log_generator.py attack   # Heavy attack scenario
python3 src/log_generator.py mixed    # Realistic mixed scenario
```

### 2. Run C Detection Engine

```bash
# Analyze specific log file
./brute_force_detector logs/auth_mixed.log

# Or use make targets:
make run-mixed    # Analyze mixed scenario
make run-attack   # Analyze attack scenario
make run-normal   # Analyze normal scenario
```

### 3. Run Advanced Python Analyzer

```bash
# Detailed analysis with JSON export
python3 src/advanced_analyzer.py logs/auth_mixed.log

# Or use make targets:
make analyze-mixed
make analyze-attack
```

## 📈 Sample Output

### Console Alert

```
╔═══════════════════════════════════════════════════════════════╗
║                    SECURITY ALERT GENERATED                   ║
╠═══════════════════════════════════════════════════════════════╣
║ Severity:        CRITICAL                                     ║
║ Attack Type:     Brute Force Authentication                   ║
║ Source IP:       203.0.113.45                                 ║
║ Target User:     root                                         ║
║ Failed Attempts: 35                                           ║
║ First Seen:      2026-01-06 14:23:15                          ║
║ Last Seen:       2026-01-06 14:45:32                          ║
╠═══════════════════════════════════════════════════════════════╣
║ Recommended Action: Block IP, Review Logs, Update IDS Rules  ║
╚═══════════════════════════════════════════════════════════════╝
```

### Statistics Summary

```
╔═══════════════════════════════════════════════════════════════╗
║                    SCAN STATISTICS SUMMARY                    ║
╠═══════════════════════════════════════════════════════════════╣
║ Total Logs Processed:     847                                 ║
║ Failed Login Attempts:    156                                 ║
║ Successful Logins:        623                                 ║
║ Total Alerts Generated:   3                                   ║
║   - Critical Alerts:      1                                   ║
║   - High Alerts:          1                                   ║
║   - Medium Alerts:        1                                   ║
║ Scan Duration:            0.15 seconds                        ║
╚═══════════════════════════════════════════════════════════════╝
```

## Configuration

### Detection Thresholds

Edit `src/brute_force_detector.c`:

```c
#define ALERT_THRESHOLD 5                // Failed attempts before alert
#define TIME_WINDOW 300                  // Time window in seconds
#define HIGH_SEVERITY_THRESHOLD 10       // High severity threshold
#define CRITICAL_SEVERITY_THRESHOLD 20   // Critical severity threshold
```

### Python Analyzer

Edit `src/advanced_analyzer.py`:

```python
analyzer = BruteForceAnalyzer(
    threshold=5,        # Alert threshold
    time_window=300     # Time window in seconds
)
```

## 📁 Output Files

### Generated Reports

1. **security_alerts.txt** - Real-time alerts from C detector
2. **detailed_analysis.txt** - Comprehensive analysis report
3. **alerts.json** - Structured data for SIEM integration

### Report Contents

- Executive summary with key metrics
- Detailed threat analysis for each alert
- Top attacking IPs and targeted users
- SOC analyst recommendations
- Incident response guidelines

## Learning Outcomes

This project demonstrates:

### Technical Skills
- **C Programming**: File I/O, string parsing, data structures
- **Python Development**: Log analysis, data processing, reporting
- **Cybersecurity**: Authentication security, threat detection
- **SOC Operations**: Alert triage, incident response, threat intelligence

### Professional Concepts
- Security Information and Event Management (SIEM)
- Intrusion Detection Systems (IDS)
- Security Operations Center workflows
- Incident response procedures
- Threat classification frameworks

## Real-World Applications

### SOC Analyst Skills

1. **Log Analysis**: Parse and interpret authentication logs
2. **Pattern Recognition**: Identify attack signatures
3. **Threat Assessment**: Classify severity and priority
4. **Incident Response**: Generate actionable alerts
5. **Documentation**: Create comprehensive reports

### Defensive Measures

Based on detected threats, implement:
- **Rate Limiting**: Throttle authentication attempts
- **Account Lockout**: Temporary blocks after failures
- **IP Blacklisting**: Block known attackers
- **Geo-Fencing**: Restrict access by location
- **MFA Enforcement**: Multi-factor authentication
- **Fail2ban Integration**: Automated response systems

## Advanced Features

### Future Enhancements

- [ ] Machine learning for anomaly detection
- [ ] Geolocation enrichment for IPs
- [ ] Real-time monitoring with webhooks
- [ ] Dashboard visualization
- [ ] Email/Slack alerting
- [ ] Integration with threat intelligence feeds
- [ ] Automatic response actions (fail2ban)
- [ ] Historical trend analysis
- [ ] Multi-service support (FTP, RDP, etc.)

## Technical Deep Dive

### Hash Table Implementation

The C detector uses a custom hash table for efficient IP tracking:
- **O(1) average case** lookup and insertion
- **Collision handling** with chaining
- **Memory efficient** for large log files

### Log Parsing Strategy

Multi-pattern matching for various log formats:
- Failed password attempts
- Authentication failures
- Invalid user attempts
- Accepted passwords

### Severity Classification

Dynamic severity scoring based on:
- Number of failed attempts
- Attack velocity
- Targeted accounts
- Time window analysis

## Testing Scenarios

### Included Test Cases

1. **Normal Activity**: Baseline legitimate traffic
2. **Low Intensity Attack**: 5-8 attempts (educational)
3. **Medium Intensity**: 10-15 attempts (concerning)
4. **High Intensity**: 20-30 attempts (serious)
5. **Critical Attack**: 35+ attempts (emergency)

## Use Cases

### Educational
- Learn SOC analyst workflows
- Understand authentication security
- Practice log analysis skills

### Professional
- Portfolio demonstration project
- Interview talking point
- Security operations training

### Research
- Attack pattern analysis
- Threshold optimization
- Detection algorithm comparison

## Contributing

Suggestions for improvements:
- Additional log format support
- Enhanced visualization
- New detection algorithms
- Performance optimizations

## 📄 License

MIT License - Feel free to use for learning and portfolio purposes

## 👨‍💻 Author

**Yassine Mkacher**
- Data Science & AI Engineering Student
- SESAME University, Tunisia
- Focus: Cybersecurity, ML, Deep Learning

## Related Projects

- [SmartPathAI](https://github.com/yourusername/smartpathai) - Educational AI Platform
- [Facial Recognition System](https://github.com/yourusername/facial-recognition) - Computer Vision Security
- More at: [Your Portfolio](https://yourportfolio.com)

## References

- Linux Authentication Logs Documentation
- MITRE ATT&CK Framework - Brute Force (T1110)
- NIST Cybersecurity Framework
- OWASP Authentication Security Guidelines

---

**Ethical Use Notice**: This tool is for educational and authorized security testing only. Always obtain proper authorization before analyzing systems you don't own.

**Star this project** if you found it helpful for learning SOC operations!
