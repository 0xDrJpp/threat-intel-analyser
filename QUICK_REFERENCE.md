# Threat Intelligence Toolkit - Quick Reference

## 📦 What You Got

A complete, modular Python package with:
- **3 analyzer modules** (VirusTotal, AbuseIPDB, URLScan)
- **2 utility modules** (Config Manager, Report Generator)
- **1 CLI application** (command-line interface)
- **Full documentation** (every function explained)
- **2,600+ lines of code**

## 🚀 Installation (5 steps)

```bash
# 1. Extract
cd threat_intel_toolkit

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create config
python -m threat_intel_toolkit --setup

# 4. Add API keys
nano ~/.threat_intel_toolkit.conf

# 5. Verify
python -m threat_intel_toolkit --check-config
```

## 🔑 Get Free API Keys

1. **VirusTotal**: https://www.virustotal.com/gui/join-us
2. **AbuseIPDB**: https://www.abuseipdb.com/register  
3. **URLScan.io**: https://urlscan.io/user/signup

## 💻 Command-Line Usage

```bash
# Single analysis
python -m threat_intel_toolkit --ip 1.2.3.4
python -m threat_intel_toolkit --domain malicious.com
python -m threat_intel_toolkit --url https://suspicious.com
python -m threat_intel_toolkit --hash 44d88612fea8a8f36de82e1278abb02f

# Batch analysis
python -m threat_intel_toolkit --file iocs.txt --output report.json

# Specific services only
python -m threat_intel_toolkit --ip 1.2.3.4 --services vt,abuse

# Different output formats
python -m threat_intel_toolkit --file iocs.txt --format markdown --output report.md
```

## 🐍 Python Module Usage

### Import Classes

```python
from threat_intel_toolkit.analyzers import (
    VirusTotalAnalyzer,
    AbuseIPDBAnalyzer,
    URLScanAnalyzer
)
from threat_intel_toolkit.utils import ConfigManager, ReportGenerator
```

### Basic Usage

```python
# Initialize
vt = VirusTotalAnalyzer(api_key="your_key")

# Analyze
result = vt.analyze_ip("1.2.3.4")

# Check results
if result['status'] == 'success':
    print(f"Malicious: {result['stats']['malicious']}")
```

### VirusTotal Module

```python
vt = VirusTotalAnalyzer(api_key="key")

# Methods
vt.analyze_ip("1.2.3.4")           # Check IP
vt.analyze_domain("evil.com")       # Check domain  
vt.analyze_url("https://bad.com")   # Check URL
vt.analyze_hash("abc123...")        # Check hash
vt.upload_file("/path/to/file")     # Upload file
```

### AbuseIPDB Module

```python
abuse = AbuseIPDBAnalyzer(api_key="key")

# Methods
abuse.check_ip("1.2.3.4")                        # Check IP
abuse.report_ip("1.2.3.4", [18, 22], "comment")  # Report IP
abuse.get_blacklist(confidence_minimum=90)       # Get blacklist
```

### URLScan Module

```python
scanner = URLScanAnalyzer(api_key="key")

# Methods
scanner.scan_url("https://site.com")      # Scan URL
scanner.get_result(scan_id)                # Get results
scanner.search_domain("evil.com")          # Search domain
scanner.search_ip("1.2.3.4")               # Search IP
scanner.scan_and_wait("https://site.com")  # Scan & wait
```

### Configuration Manager

```python
config = ConfigManager()

# Methods
config.get_api_key('virustotal')    # Get single key
config.get_all_api_keys()           # Get all keys
config.has_api_key('virustotal')    # Check if exists
config.validate_config()            # Validate all
config.print_config_status()        # Show status
```

### Report Generator

```python
reporter = ReportGenerator(results)

# Methods
reporter.add_result(result)                    # Add result
reporter.calculate_threat_score(result)        # Get score (0-100)
reporter.print_console_report(detailed=True)   # Console output
reporter.generate_json_report("report.json")   # JSON export
reporter.generate_markdown_report("report.md") # Markdown export
reporter.generate_summary_stats()              # Get statistics
```

## 📊 Return Data Structure

All analyzers return this format:

```python
{
    "status": "success" | "error" | "not_found",
    # ... specific data fields ...
    "raw_response": {}  # Full API response
}
```

## 🎯 Common Patterns

### Check IP Reputation

```python
vt = VirusTotalAnalyzer(api_key="key")
abuse = AbuseIPDBAnalyzer(api_key="key")

# Get both perspectives
vt_result = vt.analyze_ip("1.2.3.4")
abuse_result = abuse.check_ip("1.2.3.4")

# Make decision
if vt_result['stats']['malicious'] > 5 or abuse_result['abuse_confidence_score'] > 75:
    print("HIGH RISK IP!")
```

### Analyze File Hash

```python
vt = VirusTotalAnalyzer(api_key="key")
result = vt.analyze_hash("44d88612fea8a8f36de82e1278abb02f")

if result['status'] == 'success':
    detections = result['stats']['malicious']
    total_engines = sum(result['stats'].values())
    print(f"Detected by {detections}/{total_engines} engines")
else:
    print("Hash not found in database")
```

### Batch Process IoCs

```python
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer
import time

vt = VirusTotalAnalyzer(api_key="key")
ips = ["1.2.3.4", "5.6.7.8", "9.10.11.12"]

for ip in ips:
    result = vt.analyze_ip(ip)
    if result['status'] == 'success':
        print(f"{ip}: {result['stats']['malicious']} detections")
    time.sleep(15)  # Rate limiting
```

### Generate Report

```python
from threat_intel_toolkit.utils import ReportGenerator

results = []
# ... collect analysis results ...

reporter = ReportGenerator(results)
reporter.print_console_report(detailed=True)
reporter.generate_json_report("threat_intel_report.json")
```

## 📚 Documentation Files

| File | Contents |
|------|----------|
| `README.md` | Main documentation, features, examples |
| `INSTALL.md` | Installation instructions |
| `PROJECT_OVERVIEW.md` | Technical deep-dive, how everything works |
| `docs/virustotal.md` | VirusTotal module reference |
| `docs/abuseipdb.md` | AbuseIPDB module reference |
| `TOOLKIT_SUMMARY.txt` | Complete package summary |
| `QUICK_REFERENCE.md` | This file! |

## 🔢 Module Statistics

- **Total Lines of Code**: 2,600+
- **VirusTotal Module**: 542 lines, 8 methods
- **AbuseIPDB Module**: 452 lines, 5 methods
- **URLScan Module**: 514 lines, 10 methods
- **Config Manager**: 318 lines
- **Report Generator**: 456 lines

## ⚡ Quick Tips

1. **Always check status**: `if result['status'] == 'success':`
2. **Respect rate limits**: Add delays between requests
3. **Store API keys securely**: Use environment variables in production
4. **Use verbose mode**: `check_ip(ip, verbose=True)` for detailed reports
5. **Cache results**: Avoid re-querying same indicators

## 🚨 Common Errors

| Error | Solution |
|-------|----------|
| "Invalid API key" | Check config file, verify key is correct |
| "Rate limit exceeded" | Wait before retrying, add delays |
| "Module not found" | Set PYTHONPATH or install with `pip install -e .` |
| "Connection timeout" | Check network, increase timeout parameter |

## 🎓 Learning Path

1. **Start**: Run `python -m threat_intel_toolkit --help`
2. **Test**: Try `python -m threat_intel_toolkit --ip 8.8.8.8`
3. **Batch**: Run `python -m threat_intel_toolkit --file sample_iocs.txt`
4. **Python**: Import modules and use programmatically
5. **Customize**: Build your own workflows

## 🔐 Security Notes

- ✅ For defensive security research only
- ✅ Never commit API keys to version control
- ✅ Use private scans for sensitive URLs
- ✅ Comply with all applicable laws
- ✅ Respect API terms of service

## 📞 Need Help?

1. Read `PROJECT_OVERVIEW.md` for technical details
2. Check module-specific docs in `docs/`
3. Review examples in `README.md`
4. Test with `sample_iocs.txt`

---

**Ready to start?** → `python -m threat_intel_toolkit --setup`
