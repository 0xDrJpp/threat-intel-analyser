# Threat Intelligence Analyzer

Automate security investigations by querying multiple threat intelligence platforms for IPs, domains, and URLs extracted from antimalware alerts.

## Features

- **Multi-platform analysis**: VirusTotal, AbuseIPDB, URLscan.io
- **Batch processing**: Analyze multiple IoCs from a file
- **Automated scoring**: Risk assessment based on aggregated intelligence
- **Markdown export**: Save a readable report, ready to share or drop into a wiki/ticket
- **CLI and GUI**: Use it from the terminal, or run the Streamlit GUI for a point-and-click workflow
- **Rate-limit friendly**: Built-in delays to respect API limits

## Prerequisites

1. **API Keys** (all free tier available):
   - **VirusTotal**: https://www.virustotal.com/gui/join-us
   - **AbuseIPDB**: https://www.abuseipdb.com/register
   - **URLscan.io**: https://urlscan.io/user/signup

2. **Python 3.7+** with the dependencies in `requirements.txt` (`requests` for the CLI, `streamlit` for the GUI):
   ```bash
   pip install -r requirements.txt
   ```

## Installation

```bash
# Clone or download the project
chmod +x threat_intel_analyzer.py

# Install dependencies
pip install -r requirements.txt
```

## GUI (Streamlit)

For a point-and-click experience instead of the CLI:

```bash
streamlit run streamlit_app.py
```

This opens a local web app in your browser where you can:
- Enter your API keys in the sidebar (pre-filled automatically from `~/.threat_intel.conf` or environment variables if set — see [Environment Variables](#environment-variables))
- Analyze a single IP, domain, or URL, or upload an IoC file for batch analysis
- View threat levels and per-source findings inline
- Download the results as a Markdown report

## Usage

### Single IoC Analysis

**Analyze an IP:**
```bash
python3 threat_intel_analyzer.py \
  --vt-key YOUR_VT_KEY \
  --abuse-key YOUR_ABUSE_KEY \
  --urlscan-key YOUR_URLSCAN_KEY \
  --ip 1.2.3.4
```

**Analyze a domain:**
```bash
python3 threat_intel_analyzer.py \
  --vt-key YOUR_VT_KEY \
  --abuse-key YOUR_ABUSE_KEY \
  --urlscan-key YOUR_URLSCAN_KEY \
  --domain suspicious-site.com
```

**Analyze a URL:**
```bash
python3 threat_intel_analyzer.py \
  --vt-key YOUR_VT_KEY \
  --abuse-key YOUR_ABUSE_KEY \
  --urlscan-key YOUR_URLSCAN_KEY \
  --url "https://example.com/malware.exe"
```

### Batch Analysis

Create an IoC file (`iocs.txt`):
```
# Format: type,value
ip,192.0.2.1
ip,198.51.100.42
domain,malicious-site.com
url,https://phishing-site.com/login
```

Run batch analysis:
```bash
python3 threat_intel_analyzer.py \
  --vt-key YOUR_VT_KEY \
  --abuse-key YOUR_ABUSE_KEY \
  --urlscan-key YOUR_URLSCAN_KEY \
  --file iocs.txt \
  --output results.md
```

## Integration with Security Workflows

### 1. Extract IoCs from Antimalware Logs

**Example: Parse Windows Defender logs**
```bash
# Extract IPs from Windows Defender event logs
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'} |
  Where-Object {$_.Message -match '\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'} |
  ForEach-Object {
    if ($_.Message -match '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') {
      "ip,$($matches[1])"
    }
  } | Out-File -FilePath iocs.txt
```

### 2. Automate with Cron/Task Scheduler

**Linux cron example** (daily at 2 AM):
```bash
0 2 * * * /usr/bin/python3 /path/to/threat_intel_analyzer.py \
  --vt-key $VT_KEY \
  --abuse-key $ABUSE_KEY \
  --urlscan-key $URLSCAN_KEY \
  --file /var/log/iocs_today.txt \
  --output /var/log/threat_intel_$(date +\%Y\%m\%d).md
```

### 3. Integration with SIEM / Ticketing

Reports are Markdown, so they're best suited for attaching to tickets, wikis, or chat messages rather than
direct JSON ingestion. To feed a SIEM instead, call `ThreatIntelAnalyzer` from Python (see
[Python Integration](#python-integration)) and forward the `results` list — before formatting — as JSON:

```python
import json
import requests
from threat_intel_analyzer import ThreatIntelAnalyzer

analyzer = ThreatIntelAnalyzer(vt_api_key="...", abuseipdb_api_key="...", urlscan_api_key="...")
results = analyzer.analyze_ip("1.2.3.4")

requests.post(
    "https://splunk-server:8088/services/collector",
    headers={"Authorization": "Splunk YOUR-HEC-TOKEN"},
    data=json.dumps({"event": results}),
    # verify=True by default; only disable for a trusted self-signed internal HEC endpoint
)
```

## API Rate Limits (Free Tier)

- **VirusTotal**: 4 requests/minute (500/day)
- **AbuseIPDB**: 1,000 requests/day
- **URLscan.io**: 50 submissions/day (unlimited searches)

The script includes 1-second delays between requests to respect these limits.

## Output Format

Results are saved as a Markdown report, one section per indicator:

```markdown
# Threat Intelligence Report

Generated: 2026-08-06T10:30:00

## 192.0.2.1 (ip)

**Threat Level:** 🔴 HIGH

### VirusTotal
- Detections: 5/68
- Suspicious: 2
- Reputation: -15
- Country: US

### AbuseIPDB
- Abuse Confidence Score: 85%
- Total Reports: 12
- Country: US
- Whitelisted: False

---
```

## Threat Level Scoring

- 🔴 **HIGH**: Multiple detections (VT ≥5 or AbuseIPDB ≥75%)
- 🟡 **MEDIUM**: Some detections (VT 2-4 or AbuseIPDB 25-74%)
- 🟢 **LOW**: Clean or minimal detections

## Advanced Usage

### Environment Variables

Store API keys securely:

```bash
export VT_API_KEY="your_virustotal_key"
export ABUSE_API_KEY="your_abuseipdb_key"
export URLSCAN_API_KEY="your_urlscan_key"

python3 threat_intel_analyzer.py \
  --vt-key $VT_API_KEY \
  --abuse-key $ABUSE_API_KEY \
  --urlscan-key $URLSCAN_API_KEY \
  --ip 1.2.3.4
```

### Python Integration

Use as a module in your own scripts:

```python
from threat_intel_analyzer import ThreatIntelAnalyzer

analyzer = ThreatIntelAnalyzer(
    vt_api_key="YOUR_KEY",
    abuseipdb_api_key="YOUR_KEY",
    urlscan_api_key="YOUR_KEY"
)

# Analyze single IoC
result = analyzer.analyze_ip("1.2.3.4")

# Batch analysis
indicators = [
    {"type": "ip", "value": "1.2.3.4"},
    {"type": "domain", "value": "evil.com"}
]
results = analyzer.batch_analyze(indicators)

# Build a Markdown report string (used by both the CLI --output flag and the GUI's download button)
markdown_report = analyzer.generate_markdown_report(results)
```

## Troubleshooting

**API Key Errors:**
- Verify keys are active and have remaining quota
- Check for trailing spaces or quotes in keys

**Rate Limiting:**
- Increase sleep time in `batch_analyze()` method
- Use paid API tiers for higher limits

**Connection Errors:**
- Check firewall/proxy settings
- Verify API endpoints are accessible

## Security Considerations

- Store API keys securely (environment variables, key vault)
- Use private scans for URLscan.io when analyzing sensitive URLs
- Review results manually for high-risk indicators
- This tool is for **defensive** security research only

## License

This tool is for educational and defensive security purposes only. Always comply with API terms of service and applicable laws.

## Contributing

Suggestions for additional threat intelligence sources:
- AlienVault OTX
- Shodan
- GreyNoise
- IPQualityScore
- PhishTank
