# Auto-Detection Feature Guide

## 📝 Flexible Input Format

The Threat Intelligence Toolkit now supports **automatic IoC type detection**, making it even easier to analyze indicators!

### Two Supported Formats

#### Format 1: Simple Format (Recommended - Auto-Detection)

Just put one IoC per line - the tool automatically detects whether it's an IP, domain, URL, or hash:

```text
# Sample file: iocs.txt
8.8.8.8
example.com
https://suspicious-site.com
44d88612fea8a8f36de82e1278abb02f
192.0.2.1
malicious-domain.net
```

**Usage:**
```bash
python -m threat_intel_toolkit --file iocs.txt
```

The tool will:
- ✅ Automatically detect each IoC type
- ✅ Show you what it detected
- ✅ Analyze with appropriate services
- ✅ **Auto-generate a markdown report** with timestamp

#### Format 2: Explicit Format (Type Specified)

For precise control, specify the type explicitly:

```text
# Format: type,value
ip,8.8.8.8
domain,example.com
url,https://suspicious-site.com
hash,44d88612fea8a8f36de82e1278abb02f
```

**Usage:**
```bash
python -m threat_intel_toolkit --file iocs.txt
```

### Auto-Detection Rules

The tool uses intelligent pattern matching:

| Type | Detection Pattern | Example |
|------|------------------|---------|
| **URL** | Starts with http://, https://, ftp:// | `https://example.com` |
| **IP** | Four octets (0-255) separated by dots | `192.168.1.1` |
| **Hash (MD5)** | 32 hexadecimal characters | `44d88612fea8a8f36de82e1278abb02f` |
| **Hash (SHA-1)** | 40 hexadecimal characters | `3395856ce81f2b7382dee72602f798b642f14140` |
| **Hash (SHA-256)** | 64 hexadecimal characters | `275a021bbfb6489e54d471899f7db9d1663fc...` |
| **Domain** | Standard domain format | `example.com`, `sub.example.co.uk` |

### Automatic Markdown Report Generation

When you analyze IoCs from a file, the tool **automatically saves a markdown report**:

```bash
python -m threat_intel_toolkit --file iocs.txt
```

**Output:**
```
Auto-saving report to: threat_intel_report_20251117_143052.md
✓ Markdown report saved to: threat_intel_report_20251117_143052.md
```

The report includes:
- 📊 Executive summary with threat distribution
- 🎯 Detailed analysis of each indicator (sorted by threat level)
- 💡 Automated recommendations based on findings
- 📝 Complete metadata and timestamps

### Custom Report Names

You can still specify a custom output filename:

```bash
# Custom name
python -m threat_intel_toolkit --file iocs.txt --output my_report.md

# JSON format instead
python -m threat_intel_toolkit --file iocs.txt --output report.json --format json

# Console output only (no file)
python -m threat_intel_toolkit --file iocs.txt --format console
```

## 📊 Enhanced Markdown Reports

Reports now include:

### 1. Executive Summary
- Threat distribution table with percentages
- Services used
- Overall statistics

### 2. Detailed Analysis
- **Sorted by threat score** (highest risk first)
- Comprehensive tables for each service
- Visual indicators (🔴🟠🟡🟢)
- Detection rates and confidence scores

### 3. Automated Recommendations
- Risk-based action items
- Critical alerts for high-threat concentrations
- Specific mitigation steps

### 4. Metadata
- Generation timestamp
- Tool version
- Services used

## 🎯 Example Workflow

### Quick Analysis
```bash
# 1. Create a simple text file with IoCs (one per line)
cat > suspicious_indicators.txt << EOF
1.2.3.4
malicious-site.com
https://phishing-page.com/login
44d88612fea8a8f36de82e1278abb02f
EOF

# 2. Run analysis (auto-generates report)
python -m threat_intel_toolkit --file suspicious_indicators.txt

# 3. Open the generated markdown report
# Report name: threat_intel_report_YYYYMMDD_HHMMSS.md
```

### Extract IoCs from Logs
```bash
# Extract IPs from firewall log
grep "BLOCKED" firewall.log | awk '{print $5}' | sort -u > blocked_ips.txt

# Analyze automatically
python -m threat_intel_toolkit --file blocked_ips.txt

# Result: Auto-generated markdown report with all findings
```

### Analyze Email Attachments
```bash
# Get hashes of suspicious attachments
sha256sum suspicious_*.exe | awk '{print $1}' > hashes.txt

# Analyze
python -m threat_intel_toolkit --file hashes.txt

# Check the generated report for known malware
```

## 💡 Tips

1. **Comments are supported**: Lines starting with `#` are ignored
2. **Empty lines are skipped**: Use them to organize your IoC file
3. **Mixed types work**: Combine IPs, domains, URLs, and hashes in one file
4. **Auto-reporting**: Reports are automatically saved with timestamps
5. **No format needed**: Just paste your IoCs, one per line!

## 🚀 Quick Start Examples

### Scenario 1: Investigate SIEM Alert
```bash
# Copy suspicious IPs from SIEM alert
echo "203.0.113.45" > alert_iocs.txt
echo "198.51.100.67" >> alert_iocs.txt

# Analyze
python -m threat_intel_toolkit --file alert_iocs.txt

# Review the auto-generated markdown report
```

### Scenario 2: Phishing Email Analysis
```bash
# Extract URLs from suspicious email
cat phishing_email.txt | grep -oP 'https?://[^\s<>"]+' > email_urls.txt

# Analyze
python -m threat_intel_toolkit --file email_urls.txt

# Report shows threat assessment for each URL
```

### Scenario 3: Malware Sandbox Analysis
```bash
# Export file hashes from sandbox
echo "44d88612fea8a8f36de82e1278abb02f" > malware_hashes.txt

# Analyze
python -m threat_intel_toolkit --file malware_hashes.txt

# Get comprehensive report with detection ratios
```

## 📂 Sample Files Included

The package includes example files:

- `sample_iocs.txt` - Explicit format with type,value
- `sample_iocs_simple.txt` - Simple format with auto-detection

Try them:
```bash
python -m threat_intel_toolkit --file sample_iocs_simple.txt
```

---

**Note:** The auto-detection feature makes it incredibly easy to copy/paste IoCs from any source and get instant analysis with a professional markdown report!
