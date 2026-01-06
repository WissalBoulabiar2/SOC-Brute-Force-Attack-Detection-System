# SOC Brute Force Detection - Quick Reference Guide

## Quick Start (30 seconds)

```bash
cd soc-brute-force-detection
make demo
```

This runs the complete demonstration pipeline.

---

## 📋 Common Commands

### Build & Compile
```bash
make build              # Compile C detector
make clean              # Remove generated files
```

### Generate Test Logs
```bash
make generate-logs      # Generate all scenarios
python3 src/log_generator.py normal    # Normal traffic only
python3 src/log_generator.py mixed     # Mixed (recommended)
python3 src/log_generator.py attack    # Heavy attack
```

### Run Detection
```bash
make run-mixed          # C detector on mixed logs
make run-attack         # C detector on attack logs
./brute_force_detector logs/custom.log  # Custom log file
```

### Run Analysis
```bash
make analyze-mixed      # Python analyzer on mixed logs
make analyze-attack     # Python analyzer on attack logs
python3 src/advanced_analyzer.py logs/custom.log  # Custom
```

---

## 📁 Project Structure

```
soc-brute-force-detection/
├── src/
│   ├── brute_force_detector.c    # Main C detection engine
│   ├── log_generator.py          # Log generator
│   └── advanced_analyzer.py      # Python analysis tool
├── logs/                         # Generated authentication logs
│   ├── auth_mixed.log
│   ├── auth_attack.log
│   └── auth_normal.log
├── reports/                      # Detection results
│   ├── security_alerts.txt       # C detector alerts
│   ├── detailed_analysis.txt     # Python report
│   └── alerts.json              # SIEM-ready JSON
├── docs/                         # Documentation
│   ├── TECHNICAL.md
│   └── PROJECT_HIGHLIGHTS.md
├── Makefile                      # Build automation
├── setup.sh                      # Interactive setup
└── README.md                     # Main documentation
```

---

## Detection Thresholds

| Threshold | Failed Attempts | Color Code |
|-----------|----------------|------------|
| MEDIUM    | 5-9            | Cyan       |
| HIGH      | 10-19          | Yellow     |
| CRITICAL  | 20+            | Red        |

---

## Output Files

### security_alerts.txt
Real-time alerts from C detector
```
ALERT: CRITICAL | IP: 203.0.113.45 | User: root | Attempts: 35 | ...
```

### detailed_analysis.txt
Comprehensive analysis report with:
- Executive summary
- Detailed threat analysis
- Top attackers
- SOC recommendations

### alerts.json
SIEM-ready structured data
```json
{
  "alerts": [...],
  "statistics": {...},
  "top_attackers": [...]
}
```

---

## Configuration

### C Detector (brute_force_detector.c)
```c
#define ALERT_THRESHOLD 5                // Min failures for alert
#define HIGH_SEVERITY_THRESHOLD 10       // High severity
#define CRITICAL_SEVERITY_THRESHOLD 20   // Critical severity
#define MAX_HASH_SIZE 1000              // Hash table size
```

### Python Analyzer (advanced_analyzer.py)
```python
analyzer = BruteForceAnalyzer(
    threshold=5,        # Alert threshold
    time_window=300     # Time window in seconds
)
```

---

## Troubleshooting

### Compilation Fails
```bash
# Check GCC version
gcc --version  # Need 11+

# Install if missing
sudo apt install gcc  # Ubuntu/Debian
```

### Log Files Not Found
```bash
# Regenerate logs
mkdir -p logs reports
make generate-logs
```

### Permission Denied
```bash
chmod +x setup.sh src/*.py
```

### Python Import Errors
```bash
# Check Python version
python3 --version  # Need 3.8+
```

---

## Usage Tips

### For Learning
1. Start with `make demo`
2. Examine generated logs in `logs/`
3. Study reports in `reports/`
4. Read `TECHNICAL.md` for deep dive

### For Development
1. Modify detection thresholds in source
2. Add new log patterns
3. Extend alert formats
4. Test with custom logs

### For Portfolio
1. Run `make demo` for screenshots
2. Highlight key statistics
3. Reference `PROJECT_HIGHLIGHTS.md`
4. Show real attack detection results

---

## 📈 Performance Notes

- **Small files (<1K lines)**: Process in <0.1s
- **Medium files (10K lines)**: Process in ~0.5s  
- **Large files (100K+ lines)**: Process in ~2-5s
- **Memory usage**: ~200KB per 1000 unique IPs

---

## Security Notes

**Ethical Use Only**
- Use only on systems you own/manage
- Obtain authorization before testing
- Do not use for unauthorized access
- Follow local laws and regulations

---

## Interview Talking Points

### Technical Skills
- "Implemented efficient hash table with O(1) lookup"
- "Built dual-language system optimizing performance"
- "Created production-ready logging and reporting"

### Problem Solving
- "Designed severity classification algorithm"
- "Optimized for high-volume log processing"
- "Implemented collision handling in C"

### Cybersecurity
- "Simulated real SOC analyst workflows"
- "Applied threat intelligence principles"
- "Created SIEM-integrable output"

---

## Related Commands

### View Results
```bash
cat reports/security_alerts.txt
less reports/detailed_analysis.txt
python3 -m json.tool reports/alerts.json
```

### Monitor Real-time
```bash
tail -f /var/log/auth.log | ./brute_force_detector /dev/stdin
```

### Compare Scenarios
```bash
./brute_force_detector logs/auth_normal.log
./brute_force_detector logs/auth_attack.log
```

---

## Additional Resources

- **Main README**: Comprehensive guide → `README.md`
- **Technical Docs**: Architecture details → `docs/TECHNICAL.md`
- **Project Highlights**: Portfolio summary → `docs/PROJECT_HIGHLIGHTS.md`
- **Source Code**: Well-commented → `src/`

---

## Getting Help

### Check Documentation
```bash
make help           # Show available commands
cat README.md       # Full user guide
cat docs/TECHNICAL.md  # Technical details
```

### Interactive Setup
```bash
./setup.sh          # Menu-driven interface
```

### Test Installation
```bash
gcc --version       # Check compiler
python3 --version   # Check Python
make --version      # Check Make
```

---

## Checklist for Demo

Before presenting:
- [ ] Run `make clean` to start fresh
- [ ] Run `make demo` to verify everything works
- [ ] Check `reports/` has all output files
- [ ] Review alerts and statistics
- [ ] Prepare to explain detection algorithm
- [ ] Have TECHNICAL.md open for reference

---

## Next Steps

### Extend the Project
1. Add machine learning detection
2. Implement geolocation lookup
3. Create web dashboard
4. Add fail2ban integration
5. Support more log formats

### Apply the Skills
1. Deploy on personal server
2. Monitor real authentication logs
3. Create custom detection rules
4. Build automated response system
5. Integrate with existing SIEM

---

This quick reference guide provides everything needed to effectively use and demonstrate the SOC Brute Force Detection System.
