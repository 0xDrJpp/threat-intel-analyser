# Threat Intelligence Toolkit

A comprehensive, modular Python toolkit for automated threat intelligence analysis using VirusTotal, AbuseIPDB, and URLScan.io APIs. Designed for security researchers, penetration testers, and incident responders.

## 🎯 Features

- **Multi-Service Integration**: Query VirusTotal, AbuseIPDB, and URLScan.io from a single interface
- **Comprehensive Analysis**: Analyze IPs, domains, URLs, and file hashes
- **Modular Architecture**: Each service is a separate, reusable module
- **Batch Processing**: Analyze multiple indicators from a file
- **Flexible Configuration**: Support for config files and environment variables
- **Multiple Output Formats**: Console, JSON, and Markdown reports
- **Automated Threat Scoring**: Intelligent risk assessment based on aggregated data
- **Well-Documented**: Extensive inline documentation and examples

## 📋 Table of Contents

- [Installation](#installation)
- [Configuration](#configuration)
- [Quick Start](#quick-start)
- [Usage](#usage)
  - [Single Indicator Analysis](#single-indicator-analysis)
  - [Batch Analysis](#batch-analysis)
  - [Using as a Python Module](#using-as-a-python-module)
- [API Documentation](#api-documentation)
- [Project Structure](#project-structure)
- [Examples](#examples)
- [Contributing](#contributing)
- [License](#license)

## 🚀 Installation

### Prerequisites

- Python 3.7 or higher
- pip package manager
- API keys from:
  - [VirusTotal](https://www.virustotal.com/gui/join-us) (free)
  - [AbuseIPDB](https://www.abuseipdb.com/register) (free)
  - [URLScan.io](https://urlscan.io/user/signup) (free)

### Install from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/threat_intel_toolkit.git
cd threat_intel_toolkit

# Install required packages
pip install requests

# Make the package importable
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
```

### Install as a Package

```bash
pip install -e .
```

## ⚙️ Configuration

### Option 1: Configuration File (Recommended)

Create a configuration file:

```bash
python -m threat_intel_toolkit --setup
```

This creates `~/.threat_intel_toolkit.conf`. Edit it and add your API keys:

```ini
[api_keys]
virustotal = your_virustotal_api_key_here
abuseipdb = your_abuseipdb_api_key_here
urlscan = your_urlscan_api_key_here

[settings]
timeout = 30
output_format = json
verbose = true
```

### Option 2: Environment Variables

```bash
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
export URLSCAN_API_KEY="your_urlscan_key"
```

### Option 3: Command-Line Arguments

```bash
python -m threat_intel_toolkit \
  --vt-key YOUR_VT_KEY \
  --abuse-key YOUR_ABUSE_KEY \
  --urlscan-key YOUR_URLSCAN_KEY \
  --ip 1.2.3.4
```

### Check Configuration

```bash
python -m threat_intel_toolkit --check-config
```

## 🎯 Quick Start

### Analyze a Single IP

```bash
python -m threat_intel_toolkit --ip 1.2.3.4
```

### Analyze a Domain

```bash
python -m threat_intel_toolkit --domain malicious-site.com
```

### Analyze a URL

```bash
python -m threat_intel_toolkit --url https://suspicious-site.com/page
```

### Analyze a File Hash

```bash
python -m threat_intel_toolkit --hash 44d88612fea8a8f36de82e1278abb02f
```

### Batch Analysis

Create a file `iocs.txt`:
```
ip,1.2.3.4
ip,5.6.7.8
domain,malicious-site.com
url,https://phishing-site.com/login
hash,44d88612fea8a8f36de82e1278abb02f
```

Analyze all indicators:
```bash
python -m threat_intel_toolkit --file iocs.txt --output report.json --format json
```

## 📖 Usage

### Single Indicator Analysis

#### Analyze IP Address
```bash
python -m threat_intel_toolkit --ip 1.2.3.4
```

This queries:
- **VirusTotal**: Detection stats, reputation, geolocation
- **AbuseIPDB**: Abuse confidence score, reports, country info
- **URLScan.io**: Recent scans involving this IP

#### Analyze Domain
```bash
python -m threat_intel_toolkit --domain example.com --detailed
```

This queries:
- **VirusTotal**: Detection stats, WHOIS, DNS records
- **URLScan.io**: Recent scans, screenshots, page analysis

#### Analyze URL
```bash
python -m threat_intel_toolkit --url https://example.com/page
```

This queries:
- **VirusTotal**: URL reputation and detections
- **URLScan.io**: Live scan with screenshot and analysis

#### Analyze File Hash
```bash
python -m threat_intel_toolkit --hash 44d88612fea8a8f36de82e1278abb02f
```

Supports MD5, SHA-1, and SHA-256 hashes.

#### Upload File for Analysis
```bash
python -m threat_intel_toolkit --file-path /path/to/suspicious.exe
```

Uploads file to VirusTotal for scanning (max 32MB for free accounts).

### Batch Analysis

Create an IoC file with one indicator per line:

**Format:** `type,value`

```text
# Example IoC file
ip,192.0.2.1
ip,198.51.100.42
domain,malicious-site.com
domain,phishing-page.net
url,https://suspicious-site.com/malware.exe
hash,44d88612fea8a8f36de82e1278abb02f
```

Run batch analysis:
```bash
python -m threat_intel_toolkit --file iocs.txt --output report.json
```

### Output Formats

#### Console Output (Default)
```bash
python -m threat_intel_toolkit --ip 1.2.3.4
```

Human-readable output with threat scoring and color coding.

#### JSON Output
```bash
python -m threat_intel_toolkit --ip 1.2.3.4 --format json --output report.json
```

Machine-readable format for integration with other tools.

#### Markdown Output
```bash
python -m threat_intel_toolkit --file iocs.txt --format markdown --output report.md
```

Documentation-friendly format with structured data.

### Service Selection

Analyze using specific services only:

```bash
# VirusTotal only
python -m threat_intel_toolkit --ip 1.2.3.4 --services vt

# AbuseIPDB and VirusTotal
python -m threat_intel_toolkit --ip 1.2.3.4 --services vt,abuse

# All services (default)
python -m threat_intel_toolkit --ip 1.2.3.4 --services vt,abuse,urlscan
```

### Using as a Python Module

```python
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer, AbuseIPDBAnalyzer
from threat_intel_toolkit.utils import ConfigManager, ReportGenerator

# Load configuration
config = ConfigManager()

# Initialize analyzers
vt = VirusTotalAnalyzer(config.get_api_key('virustotal'))
abuse = AbuseIPDBAnalyzer(config.get_api_key('abuseipdb'))

# Analyze IP
vt_result = vt.analyze_ip("1.2.3.4")
abuse_result = abuse.check_ip("1.2.3.4")

# Generate report
results = [{"virustotal": vt_result, "abuseipdb": abuse_result}]
reporter = ReportGenerator(results)
reporter.print_console_report()
```

## 📚 API Documentation

Detailed documentation for each module:

- **[VirusTotal Module](docs/virustotal.md)** - Analyze IPs, domains, URLs, and hashes
- **[AbuseIPDB Module](docs/abuseipdb.md)** - Check IP reputation and abuse reports
- **[URLScan Module](docs/urlscan.md)** - Scan and analyze URLs and domains
- **[Configuration Module](docs/configuration.md)** - Manage API keys and settings
- **[Report Generator Module](docs/reports.md)** - Generate formatted reports

## 📁 Project Structure

```
threat_intel_toolkit/
├── __init__.py              # Package initialization
├── __main__.py              # CLI application entry point
├── analyzers/               # Analyzer modules
│   ├── __init__.py
│   ├── virustotal.py       # VirusTotal API integration
│   ├── abuseipdb.py        # AbuseIPDB API integration
│   └── urlscan.py          # URLScan.io API integration
├── utils/                   # Utility modules
│   ├── __init__.py
│   ├── config.py           # Configuration management
│   └── report.py           # Report generation
└── docs/                    # Documentation
    ├── virustotal.md
    ├── abuseipdb.md
    ├── urlscan.md
    ├── configuration.md
    └── reports.md
```

## 💡 Examples

### Example 1: Investigate Suspicious IP from SIEM Alert

```bash
# Quick check
python -m threat_intel_toolkit --ip 1.2.3.4

# Detailed analysis with JSON output
python -m threat_intel_toolkit --ip 1.2.3.4 --detailed --format json --output ip_analysis.json
```

### Example 2: Analyze URLs from Phishing Email

```bash
# Create file with URLs
cat > suspicious_urls.txt << EOF
url,https://phishing-site1.com/login
url,https://phishing-site2.com/verify
url,https://malware-distribution.com/payload.exe
EOF

# Analyze all URLs
python -m threat_intel_toolkit --file suspicious_urls.txt --output phishing_report.md --format markdown
```

### Example 3: Validate File Hash from Malware Sandbox

```python
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer

vt = VirusTotalAnalyzer(api_key="your_key")

# Check if hash is known
result = vt.analyze_hash("44d88612fea8a8f36de82e1278abb02f")

if result['status'] == 'success':
    malicious = result['stats']['malicious']
    if malicious > 5:
        print(f"⚠️ File is flagged by {malicious} vendors as malicious!")
    else:
        print("✓ File appears clean")
else:
    print("Hash not found in VirusTotal database")
```

### Example 4: Automated Daily IOC Check

```bash
#!/bin/bash
# daily_ioc_check.sh

# Extract IPs from firewall logs
grep "BLOCKED" /var/log/firewall.log | \
  awk '{print $5}' | \
  sort -u | \
  sed 's/^/ip,/' > /tmp/daily_iocs.txt

# Analyze with toolkit
python -m threat_intel_toolkit \
  --file /tmp/daily_iocs.txt \
  --output /var/reports/ioc_report_$(date +%Y%m%d).json \
  --format json

# Send to SIEM
curl -X POST https://siem.company.com/api/threat-intel \
  -H "Content-Type: application/json" \
  -d @/var/reports/ioc_report_$(date +%Y%m%d).json
```

## 🔬 Integration with Security Tools

### Splunk

```bash
# Send results to Splunk HEC
python -m threat_intel_toolkit --file iocs.txt --format json --output report.json

curl -k https://splunk-server:8088/services/collector \
  -H "Authorization: Splunk YOUR-HEC-TOKEN" \
  -d @report.json
```

### TheHive

```python
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer
import json

vt = VirusTotalAnalyzer(api_key="your_key")
result = vt.analyze_ip("1.2.3.4")

# Format for TheHive observable
observable = {
    "dataType": "ip",
    "data": "1.2.3.4",
    "tags": ["malicious"] if result['stats']['malicious'] > 0 else [],
    "message": f"VT Detections: {result['stats']['malicious']}"
}
```

## 🛡️ Security Considerations

- **API Keys**: Never commit API keys to version control
- **Private Scans**: Use `visibility="private"` for URLScan.io when analyzing sensitive URLs
- **Rate Limits**: Built-in delays respect API limits; adjust for premium accounts
- **Data Privacy**: Be aware that some services store submitted data
- **Attribution**: This tool is for **defensive** security research only

## 📊 Rate Limits

### Free Tier Limits

| Service | Rate Limit | Notes |
|---------|------------|-------|
| VirusTotal | 4 req/min, 500/day | Per API key |
| AbuseIPDB | 1,000 req/day | Per API key |
| URLScan.io | 50 submissions/day | Unlimited searches |

The toolkit includes automatic delays to respect these limits.

## 🤝 Contributing

Contributions are welcome! Areas for improvement:

- Additional threat intelligence sources (AlienVault OTX, GreyNoise, Shodan)
- Enhanced reporting formats (HTML, PDF)
- Database storage for historical analysis
- Web interface
- Integration examples for popular SIEM platforms

## 📄 License

This project is licensed under the MIT License - see LICENSE file for details.

## 🙏 Acknowledgments

- [VirusTotal](https://www.virustotal.com) - File and URL analysis
- [AbuseIPDB](https://www.abuseipdb.com) - IP reputation database
- [URLScan.io](https://urlscan.io) - URL scanning service

## 📞 Support

For issues, questions, or contributions:
- GitHub Issues: [Create an issue](https://github.com/yourusername/threat_intel_toolkit/issues)
- Documentation: [docs/](docs/)

---

**Disclaimer**: This tool is intended for legitimate security research and defensive purposes only. Users are responsible for compliance with all applicable laws and terms of service.
