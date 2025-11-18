# Installation Guide

## Quick Install

### 1. Extract the Package

```bash
# Extract the toolkit
unzip threat_intel_toolkit.zip
cd threat_intel_toolkit
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure API Keys

```bash
# Create configuration file
python -m threat_intel_toolkit --setup

# Edit the configuration file
nano ~/.threat_intel_toolkit.conf
```

Add your API keys:
```ini
[api_keys]
virustotal = YOUR_VIRUSTOTAL_API_KEY
abuseipdb = YOUR_ABUSEIPDB_API_KEY
urlscan = YOUR_URLSCAN_API_KEY
```

### 4. Verify Installation

```bash
# Check configuration
python -m threat_intel_toolkit --check-config

# Test with a simple query
python -m threat_intel_toolkit --ip 8.8.8.8
```

## Get API Keys

### VirusTotal
1. Visit: https://www.virustotal.com/gui/join-us
2. Create a free account
3. Go to your profile → API Key
4. Copy your API key

### AbuseIPDB
1. Visit: https://www.abuseipdb.com/register
2. Create a free account
3. Go to Account → API
4. Generate an API key
5. Copy your API key

### URLScan.io
1. Visit: https://urlscan.io/user/signup
2. Create a free account
3. Go to Settings & API
4. Copy your API key

## Alternative: Environment Variables

Instead of a config file, you can use environment variables:

```bash
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
export URLSCAN_API_KEY="your_urlscan_key"

python -m threat_intel_toolkit --ip 1.2.3.4
```

## Quick Test

Run a test with the sample IoC file:

```bash
python -m threat_intel_toolkit --file sample_iocs.txt
```

## Usage Examples

### Analyze single indicators
```bash
# IP address
python -m threat_intel_toolkit --ip 1.2.3.4

# Domain
python -m threat_intel_toolkit --domain example.com

# URL
python -m threat_intel_toolkit --url https://example.com

# File hash
python -m threat_intel_toolkit --hash 44d88612fea8a8f36de82e1278abb02f
```

### Batch analysis
```bash
# From file
python -m threat_intel_toolkit --file iocs.txt --output report.json

# With specific services
python -m threat_intel_toolkit --file iocs.txt --services vt,abuse

# Generate markdown report
python -m threat_intel_toolkit --file iocs.txt --format markdown --output report.md
```

## Troubleshooting

### "No module named 'threat_intel_toolkit'"

Add the package to your Python path:
```bash
export PYTHONPATH="${PYTHONPATH}:/path/to/threat_intel_toolkit"
```

Or install it properly:
```bash
pip install -e .
```

### "Invalid API Key"

- Verify your API key is correct in the config file
- Check for extra spaces or quotes
- Ensure the API key is active

### Rate Limiting

If you hit rate limits:
- Free tier has limits (VT: 4/min, AbuseIPDB: 1000/day, URLScan: 50/day)
- Add delays between requests
- Consider upgrading to premium tiers

## Next Steps

1. Read the [full documentation](README.md)
2. Check [module-specific docs](docs/)
3. Try the examples in the README
4. Integrate with your security workflow

## Support

For issues or questions:
- Check the [documentation](docs/)
- Review [examples](README.md#examples)
- Open an issue on GitHub
