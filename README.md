# Threat Intelligence Analyzer

Automate security investigations by querying multiple threat intelligence platforms for IPs, domains, and URLs extracted from antimalware alerts.

## Features

- **Multi-platform analysis**: VirusTotal, AbuseIPDB, URLscan.io
- **Batch processing**: Analyze multiple IoCs from a file
- **Automated scoring**: Risk assessment based on aggregated intelligence
- **JSON export**: Save results for integration with SIEM/SOAR
- **Rate-limit friendly**: Built-in delays to respect API limits

## Prerequisites

1. **API Keys** (all free tier available):
   - **VirusTotal**: https://www.virustotal.com/gui/join-us
   - **AbuseIPDB**: https://www.abuseipdb.com/register
   - **URLscan.io**: https://urlscan.io/user/signup

2. **Python 3.7+** with requests library:
   ```bash
   pip install requests
   ```

## Installation

```bash
# Clone or download the script
chmod +x threat_intel_analyzer.py

# Install dependencies
pip install requests
```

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
  --output results.json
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
  --output /var/log/threat_intel_$(date +\%Y\%m\%d).json
```

### 3. Integration with SIEM

**Export to Splunk:**
```bash
# Send results to Splunk HEC
curl -k https://splunk-server:8088/services/collector \
  -H "Authorization: Splunk YOUR-HEC-TOKEN" \
  -d @results.json
```

**Send to Elasticsearch:**
```bash
# Index results in Elasticsearch
curl -X POST "localhost:9200/threat-intel/_doc" \
  -H 'Content-Type: application/json' \
  -d @results.json
```

## API Rate Limits (Free Tier)

- **VirusTotal**: 4 requests/minute (500/day)
- **AbuseIPDB**: 1,000 requests/day
- **URLscan.io**: 50 submissions/day (unlimited searches)

The script includes 1-second delays between requests to respect these limits.

## Output Format

Results are saved in JSON format with this structure:

```json
{
  "indicator": "192.0.2.1",
  "type": "ip",
  "timestamp": "2025-11-17T10:30:00",
  "virustotal": {
    "status": "success",
    "malicious": 5,
    "suspicious": 2,
    "harmless": 68,
    "reputation": -15,
    "country": "US"
  },
  "abuseipdb": {
    "status": "success",
    "abuse_confidence_score": 85,
    "total_reports": 12,
    "country_code": "US",
    "is_whitelisted": false
  }
}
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
