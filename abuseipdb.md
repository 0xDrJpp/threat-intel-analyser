# AbuseIPDB Analyzer Module Documentation

The AbuseIPDB analyzer module provides integration with the AbuseIPDB API for checking IP addresses against a database of reported abusive IPs.

## Table of Contents

- [Overview](#overview)
- [Class: AbuseIPDBAnalyzer](#class-abuseipdbanalyzer)
- [Methods](#methods)
- [Abuse Categories](#abuse-categories)
- [Usage Examples](#usage-examples)
- [Rate Limits](#rate-limits)

## Overview

AbuseIPDB is a project dedicated to helping combat hackers, spammers, and abusive activity on the internet. It provides:

- **Abuse Confidence Score**: 0-100% confidence that an IP is abusive
- **Report History**: Number of reports and reporting users
- **Category Classification**: Types of abuse reported
- **Geographic Information**: Country, ISP, usage type
- **Whitelist Status**: Whether IP is on the whitelist

## Class: AbuseIPDBAnalyzer

```python
from threat_intel_toolkit.analyzers import AbuseIPDBAnalyzer

abuse = AbuseIPDBAnalyzer(
    api_key="your_api_key_here",
    timeout=30  # Optional, default 30 seconds
)
```

## Methods

### check_ip(ip_address: str, max_age_days: int = 90, verbose: bool = True) -> Dict

Check an IP address for abuse reports.

**Parameters:**
- `ip_address` (str): IP address to check
- `max_age_days` (int): Maximum age of reports in days (default: 90, max: 365)
- `verbose` (bool): Include detailed report information (default: True)

**Returns:**
```python
{
    "status": "success" | "error",
    "ip": str,
    "abuse_confidence_score": int,  # 0-100
    "usage_type": str,  # e.g., "Data Center/Web Hosting/Transit"
    "isp": str,
    "domain": str,
    "hostnames": list,
    "country_code": str,
    "country_name": str,
    "is_whitelisted": bool,
    "is_tor": bool,
    "total_reports": int,
    "num_distinct_users": int,
    "last_reported_at": str,
    "reports": list  # If verbose=True
}
```

**Confidence Score Interpretation:**
- **100**: Definitely abusive
- **75-99**: Very likely abusive
- **50-74**: Likely abusive
- **25-49**: Possibly abusive
- **0-24**: Probably not abusive

**Example:**
```python
result = abuse.check_ip("1.2.3.4")

if result['status'] == 'success':
    score = result['abuse_confidence_score']
    
    if score >= 75:
        print(f"🔴 HIGH RISK - Confidence: {score}%")
    elif score >= 50:
        print(f"🟡 MEDIUM RISK - Confidence: {score}%")
    else:
        print(f"🟢 LOW RISK - Confidence: {score}%")
    
    print(f"Total reports: {result['total_reports']}")
    print(f"Country: {result['country_name']}")
    print(f"ISP: {result['isp']}")
```

### report_ip(ip_address: str, categories: List[int], comment: str = "") -> Dict

Report an IP address for abusive activity.

**Parameters:**
- `ip_address` (str): IP to report
- `categories` (List[int]): List of category IDs (see Abuse Categories below)
- `comment` (str): Description of the abuse (max 1024 chars)

**Returns:**
```python
{
    "status": "success" | "error",
    "ip": str,
    "abuse_confidence_score": int,
    "message": str
}
```

**Example:**
```python
# Report SSH brute-force attempt
result = abuse.report_ip(
    ip_address="1.2.3.4",
    categories=[18, 22],  # Brute-Force + SSH
    comment="Multiple failed SSH login attempts from this IP"
)

if result['status'] == 'success':
    print(f"Report submitted successfully")
    print(f"New confidence score: {result['abuse_confidence_score']}%")
```

### get_blacklist(confidence_minimum: int = 90, limit: int = 10000) -> Dict

Retrieve the AbuseIPDB blacklist.

**Parameters:**
- `confidence_minimum` (int): Minimum confidence score (0-100, default: 90)
- `limit` (int): Maximum IPs to return (max: 10000)

**Returns:**
```python
{
    "status": "success" | "error",
    "generated_at": str,
    "count": int,
    "blacklist": list
}
```

**Example:**
```python
result = abuse.get_blacklist(confidence_minimum=95, limit=100)

print(f"Blacklist has {result['count']} IPs")
for ip_info in result['blacklist'][:10]:
    print(f"{ip_info['ipAddress']}: {ip_info['abuseConfidenceScore']}%")
```

## Abuse Categories

Use these category IDs when reporting abusive IPs:

| ID | Category | Description |
|----|----------|-------------|
| 3 | Fraud Orders | Fraudulent orders |
| 4 | DDoS Attack | Distributed Denial of Service |
| 5 | FTP Brute-Force | FTP login attacks |
| 6 | Ping of Death | Malformed ping packets |
| 7 | Phishing | Phishing websites |
| 8 | Fraud VoIP | VoIP fraud |
| 9 | Open Proxy | Open proxy server |
| 10 | Web Spam | Website spam |
| 11 | Email Spam | Spam emails |
| 12 | Blog Spam | Blog comment spam |
| 13 | VPN IP | VPN service IP |
| 14 | Port Scan | Port scanning activity |
| 15 | Hacking | Hacking attempts |
| 16 | SQL Injection | SQL injection attacks |
| 17 | Spoofing | IP spoofing |
| 18 | Brute-Force | Brute-force login attempts |
| 19 | Bad Web Bot | Malicious web bot |
| 20 | Exploited Host | Compromised server |
| 21 | Web App Attack | Web application attacks |
| 22 | SSH | SSH attacks |
| 23 | IoT Targeted | IoT device attacks |

**Get category name programmatically:**
```python
from threat_intel_toolkit.analyzers import AbuseIPDBAnalyzer

category_name = AbuseIPDBAnalyzer.get_category_name(14)
print(category_name)  # "Port Scan"
```

## Usage Examples

### Example 1: Check Multiple IPs

```python
from threat_intel_toolkit.analyzers import AbuseIPDBAnalyzer
import time

abuse = AbuseIPDBAnalyzer(api_key="your_key")

ips_to_check = ["1.2.3.4", "5.6.7.8", "9.10.11.12"]

for ip in ips_to_check:
    result = abuse.check_ip(ip)
    
    if result['status'] == 'success':
        print(f"\n{'='*50}")
        print(f"IP: {ip}")
        print(f"Confidence: {result['abuse_confidence_score']}%")
        print(f"Reports: {result['total_reports']}")
        print(f"Country: {result['country_name']}")
        print(f"Whitelisted: {result['is_whitelisted']}")
        print(f"Tor Exit Node: {result['is_tor']}")
    
    time.sleep(1)  # Rate limiting
```

### Example 2: Analyze Reports

```python
result = abuse.check_ip("1.2.3.4", max_age_days=30, verbose=True)

if result['status'] == 'success' and 'reports' in result:
    print(f"IP has {len(result['reports'])} reports in the last 30 days")
    
    # Count categories
    from collections import Counter
    categories = []
    for report in result['reports']:
        categories.extend(report.get('categories', []))
    
    category_counts = Counter(categories)
    print("\nMost common abuse types:")
    for cat_id, count in category_counts.most_common(5):
        cat_name = AbuseIPDBAnalyzer.get_category_name(cat_id)
        print(f"  {cat_name}: {count} reports")
```

### Example 3: Automated Reporting from Logs

```python
import re

def parse_auth_log(log_file):
    """Parse SSH authentication failures from log."""
    failures = {}
    
    with open(log_file) as f:
        for line in f:
            if "Failed password" in line:
                match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    ip = match.group(1)
                    failures[ip] = failures.get(ip, 0) + 1
    
    return failures

# Parse logs
failures = parse_auth_log("/var/log/auth.log")

# Report IPs with > 10 failures
abuse = AbuseIPDBAnalyzer(api_key="your_key")

for ip, count in failures.items():
    if count > 10:
        result = abuse.report_ip(
            ip_address=ip,
            categories=[18, 22],  # Brute-Force + SSH
            comment=f"{count} failed SSH authentication attempts"
        )
        print(f"Reported {ip}: {result['message']}")
        time.sleep(1)
```

### Example 4: Build Custom Firewall Rules

```python
def get_high_risk_ips(min_confidence=90):
    """Get IPs with high abuse confidence."""
    abuse = AbuseIPDBAnalyzer(api_key="your_key")
    
    result = abuse.get_blacklist(
        confidence_minimum=min_confidence,
        limit=1000
    )
    
    if result['status'] == 'success':
        return [
            ip_info['ipAddress'] 
            for ip_info in result['blacklist']
        ]
    return []

# Get high-risk IPs
high_risk_ips = get_high_risk_ips(95)

# Generate iptables rules
print("# AbuseIPDB Blacklist Rules")
for ip in high_risk_ips:
    print(f"iptables -A INPUT -s {ip} -j DROP")
```

## Rate Limits

### Free Tier
- **Daily Limit**: 1,000 requests per day
- **Rate Limiting**: Enforced to prevent abuse

### Best Practices

```python
import time
from datetime import datetime

class RateLimitedAbuseIPDB:
    def __init__(self, api_key, requests_per_day=1000):
        self.abuse = AbuseIPDBAnalyzer(api_key)
        self.requests_per_day = requests_per_day
        self.requests_made = 0
        self.last_reset = datetime.now().date()
    
    def check_ip(self, ip):
        # Reset counter if new day
        if datetime.now().date() != self.last_reset:
            self.requests_made = 0
            self.last_reset = datetime.now().date()
        
        # Check limit
        if self.requests_made >= self.requests_per_day:
            return {
                "status": "error",
                "message": "Daily rate limit reached"
            }
        
        result = self.abuse.check_ip(ip)
        self.requests_made += 1
        
        return result
```

## See Also

- [VirusTotal Module](virustotal.md)
- [URLScan Module](urlscan.md)
- [Main README](../README.md)
