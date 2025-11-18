# VirusTotal Analyzer Module Documentation

The VirusTotal analyzer module provides comprehensive integration with the VirusTotal API v3 for analyzing IPs, domains, URLs, file hashes, and file uploads.

## Table of Contents

- [Overview](#overview)
- [Class: VirusTotalAnalyzer](#class-virustotalanalyzer)
- [Methods](#methods)
- [Usage Examples](#usage-examples)
- [Return Data Structures](#return-data-structures)
- [Rate Limits](#rate-limits)
- [Error Handling](#error-handling)

## Overview

VirusTotal is a service that analyzes suspicious files, URLs, domains, and IP addresses for malware and other threats. It aggregates data from over 70 antivirus engines and website scanners.

### Capabilities

- **IP Analysis**: Reputation, geolocation, ASN, detection statistics
- **Domain Analysis**: WHOIS, DNS records, reputation, category classification
- **URL Analysis**: Security vendor detections, scan results
- **File Hash Analysis**: Check if a hash is known, view detection statistics
- **File Upload**: Submit files for scanning (max 32MB free tier)

## Class: VirusTotalAnalyzer

```python
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer

vt = VirusTotalAnalyzer(
    api_key="your_api_key_here",
    timeout=30  # Optional, default 30 seconds
)
```

### Parameters

- **api_key** (str, required): Your VirusTotal API key
- **timeout** (int, optional): Request timeout in seconds (default: 30)

### Attributes

- **api_key** (str): The API key being used
- **base_url** (str): VirusTotal API v3 base URL
- **timeout** (int): Request timeout setting

## Methods

### analyze_ip(ip_address: str) -> Dict

Analyze an IP address.

**Parameters:**
- `ip_address` (str): IP address to analyze (e.g., "8.8.8.8")

**Returns:**
Dictionary containing:
```python
{
    "status": "success" | "error" | "not_found",
    "ip": str,
    "stats": {
        "malicious": int,
        "suspicious": int,
        "harmless": int,
        "undetected": int
    },
    "reputation": int,  # Reputation score (can be negative)
    "country": str,
    "asn": int,
    "owner": str,
    "last_analysis_date": str,
    "total_votes": {
        "harmless": int,
        "malicious": int
    }
}
```

**Example:**
```python
result = vt.analyze_ip("1.2.3.4")
if result['status'] == 'success':
    print(f"Malicious detections: {result['stats']['malicious']}")
    print(f"Reputation: {result['reputation']}")
    print(f"Country: {result['country']}")
```

---

### analyze_domain(domain: str) -> Dict

Analyze a domain name.

**Parameters:**
- `domain` (str): Domain to analyze (e.g., "example.com")

**Returns:**
Dictionary containing:
```python
{
    "status": "success" | "error" | "not_found",
    "domain": str,
    "stats": {
        "malicious": int,
        "suspicious": int,
        "harmless": int,
        "undetected": int
    },
    "reputation": int,
    "categories": dict,  # Domain categorization by vendors
    "creation_date": int,  # Unix timestamp
    "last_update_date": int,
    "popularity_ranks": dict,
    "total_votes": dict
}
```

**Example:**
```python
result = vt.analyze_domain("malicious-site.com")
if result['stats']['malicious'] > 0:
    print(f"⚠️ Domain flagged by {result['stats']['malicious']} vendors")
    print(f"Categories: {result['categories']}")
```

---

### analyze_url(url: str) -> Dict

Analyze a URL. If the URL hasn't been scanned before, it will be automatically submitted.

**Parameters:**
- `url` (str): URL to analyze (e.g., "https://example.com/page")

**Returns:**
Dictionary containing:
```python
{
    "status": "success" | "error",
    "url": str,
    "stats": {
        "malicious": int,
        "suspicious": int,
        "harmless": int,
        "undetected": int
    },
    "scan_id": str,
    "permalink": str,  # Link to VirusTotal GUI
    "last_analysis_date": str
}
```

**Example:**
```python
result = vt.analyze_url("https://suspicious-site.com")
if result['status'] == 'success':
    detection_rate = result['stats']['malicious']
    print(f"Malicious detections: {detection_rate}")
    print(f"View full report: {result['permalink']}")
```

---

### scan_url(url: str) -> Dict

Submit a URL for scanning without checking for existing results.

**Parameters:**
- `url` (str): URL to scan

**Returns:**
Dictionary containing:
```python
{
    "status": "success" | "error",
    "url": str,
    "scan_id": str,
    "permalink": str,
    "message": str
}
```

**Example:**
```python
result = vt.scan_url("https://newsite.com")
print(f"Scan submitted: {result['scan_id']}")
print("Wait 30-60 seconds, then use analyze_url() to get results")
```

---

### analyze_hash(file_hash: str) -> Dict

Analyze a file hash (MD5, SHA-1, or SHA-256).

**Parameters:**
- `file_hash` (str): File hash in MD5, SHA-1, or SHA-256 format

**Returns:**
Dictionary containing:
```python
{
    "status": "success" | "error" | "not_found",
    "hash": str,
    "stats": {
        "malicious": int,
        "suspicious": int,
        "harmless": int,
        "undetected": int
    },
    "file_type": str,
    "file_size": int,
    "names": list,  # Known file names
    "reputation": int,
    "signature_info": dict,
    "md5": str,
    "sha1": str,
    "sha256": str
}
```

**Example:**
```python
# Works with any hash format
hash_md5 = "44d88612fea8a8f36de82e1278abb02f"
result = vt.analyze_hash(hash_md5)

if result['status'] == 'success':
    print(f"File type: {result['file_type']}")
    print(f"Size: {result['file_size']} bytes")
    print(f"Malicious detections: {result['stats']['malicious']}")
    
    if result['names']:
        print(f"Known names: {', '.join(result['names'][:3])}")
elif result['status'] == 'not_found':
    print("Hash not found in VirusTotal database")
```

---

### upload_file(file_path: str) -> Dict

Upload a file to VirusTotal for scanning.

**Parameters:**
- `file_path` (str): Path to the file to upload

**Returns:**
Dictionary containing:
```python
{
    "status": "success" | "error",
    "file_path": str,
    "scan_id": str,
    "permalink": str,
    "message": str
}
```

**File Size Limits:**
- Free tier: 32 MB
- Premium: 650 MB

**Example:**
```python
result = vt.upload_file("/path/to/suspicious.exe")

if result['status'] == 'success':
    print(f"File uploaded successfully!")
    print(f"Scan ID: {result['scan_id']}")
    print(f"View results: {result['permalink']}")
    print("Analysis may take several minutes...")
else:
    print(f"Upload failed: {result['message']}")
```

---

### get_scan_results(scan_id: str) -> Dict

Retrieve results for a previously submitted scan.

**Parameters:**
- `scan_id` (str): Scan ID from upload_file() or scan_url()

**Returns:**
Dictionary containing scan analysis results

**Example:**
```python
# After uploading a file
upload_result = vt.upload_file("malware.exe")
scan_id = upload_result['scan_id']

# Wait a few minutes, then check results
import time
time.sleep(120)

result = vt.get_scan_results(scan_id)
if result['scan_status'] == 'completed':
    print(f"Analysis complete!")
    print(f"Results: {result['stats']}")
```

## Usage Examples

### Example 1: Quick IP Check

```python
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer

vt = VirusTotalAnalyzer(api_key="your_key")

# Analyze IP
result = vt.analyze_ip("1.2.3.4")

# Simple threat assessment
if result['status'] == 'success':
    malicious = result['stats']['malicious']
    
    if malicious >= 5:
        print("🔴 HIGH RISK - Multiple detections")
    elif malicious >= 2:
        print("🟡 MEDIUM RISK - Some detections")
    elif malicious >= 1:
        print("🟠 LOW RISK - Minimal detections")
    else:
        print("🟢 CLEAN - No detections")
    
    print(f"\nDetection stats:")
    print(f"  Malicious: {result['stats']['malicious']}")
    print(f"  Suspicious: {result['stats']['suspicious']}")
    print(f"  Harmless: {result['stats']['harmless']}")
```

### Example 2: Analyze Multiple Hashes

```python
hashes = [
    "44d88612fea8a8f36de82e1278abb02f",
    "098f6bcd4621d373cade4e832627b4f6",
    "5d41402abc4b2a76b9719d911017c592"
]

vt = VirusTotalAnalyzer(api_key="your_key")

for file_hash in hashes:
    result = vt.analyze_hash(file_hash)
    
    if result['status'] == 'success':
        print(f"\nHash: {file_hash}")
        print(f"Detections: {result['stats']['malicious']}/{sum(result['stats'].values())}")
        print(f"File type: {result['file_type']}")
    else:
        print(f"\nHash: {file_hash} - Not found")
    
    # Rate limiting
    time.sleep(15)  # VT free tier: 4 requests per minute
```

### Example 3: Domain Investigation

```python
vt = VirusTotalAnalyzer(api_key="your_key")

domain = "suspicious-domain.com"
result = vt.analyze_domain(domain)

if result['status'] == 'success':
    print(f"=== Analysis for {domain} ===\n")
    
    # Detection stats
    print(f"Malicious votes: {result['stats']['malicious']}")
    print(f"Reputation score: {result['reputation']}")
    
    # Category information
    if result['categories']:
        print(f"\nCategories:")
        for vendor, category in result['categories'].items():
            print(f"  {vendor}: {category}")
    
    # Popularity
    if result['popularity_ranks']:
        print(f"\nPopularity ranks:")
        for source, rank in result['popularity_ranks'].items():
            print(f"  {source}: #{rank['rank']}")
```

### Example 4: Automated File Analysis Pipeline

```python
import os
from threat_intel_toolkit.analyzers import VirusTotalAnalyzer

vt = VirusTotalAnalyzer(api_key="your_key")

def analyze_suspicious_files(directory):
    """Analyze all files in a directory."""
    
    results = []
    
    for filename in os.listdir(directory):
        filepath = os.path.join(directory, filename)
        
        if os.path.isfile(filepath):
            print(f"Uploading: {filename}")
            
            result = vt.upload_file(filepath)
            
            if result['status'] == 'success':
                results.append({
                    'filename': filename,
                    'scan_id': result['scan_id'],
                    'permalink': result['permalink']
                })
            
            time.sleep(15)  # Rate limiting
    
    return results

# Analyze files
suspicious_dir = "/path/to/suspicious_files"
scan_results = analyze_suspicious_files(suspicious_dir)

# Save scan IDs for later retrieval
with open('scan_ids.txt', 'w') as f:
    for result in scan_results:
        f.write(f"{result['filename']},{result['scan_id']}\n")

print(f"\n{len(scan_results)} files submitted for analysis")
print("Check results in 5-10 minutes using scan IDs")
```

## Return Data Structures

### Success Response

```python
{
    "status": "success",
    # ... data fields specific to the method ...
    "raw_response": dict  # Full API response
}
```

### Error Response

```python
{
    "status": "error",
    "code": int,  # HTTP status code
    "message": str  # Error description
}
```

### Not Found Response

```python
{
    "status": "not_found",
    "message": "Resource not found in VirusTotal database"
}
```

## Rate Limits

### Free Tier

- **Requests**: 4 per minute
- **Daily limit**: 500 requests per day
- **File uploads**: 32 MB maximum size

### Premium Tier

- **Requests**: Significantly higher limits
- **File uploads**: 650 MB maximum size
- **Additional features**: Detailed reports, bulk downloads

### Rate Limiting Best Practices

```python
import time

# For free tier (4 req/min = 15 seconds between requests)
for indicator in indicators:
    result = vt.analyze_ip(indicator)
    time.sleep(15)  # Wait 15 seconds between requests

# Or use batch processing with delays
def analyze_batch(items, delay=15):
    results = []
    for item in items:
        result = vt.analyze_hash(item)
        results.append(result)
        if item != items[-1]:  # Don't sleep after last item
            time.sleep(delay)
    return results
```

## Error Handling

### Common Errors

1. **Invalid API Key (401)**
```python
result = vt.analyze_ip("1.2.3.4")
if result.get('code') == 401:
    print("Invalid API key")
```

2. **Rate Limit Exceeded (429)**
```python
if result.get('code') == 429:
    print("Rate limit exceeded. Wait before retrying.")
    time.sleep(60)
```

3. **Not Found (404)**
```python
if result['status'] == 'not_found':
    print("Indicator not in VirusTotal database")
```

### Robust Error Handling Example

```python
def safe_vt_query(vt, query_type, value, max_retries=3):
    """
    Query VirusTotal with retry logic.
    """
    for attempt in range(max_retries):
        try:
            if query_type == 'ip':
                result = vt.analyze_ip(value)
            elif query_type == 'domain':
                result = vt.analyze_domain(value)
            elif query_type == 'hash':
                result = vt.analyze_hash(value)
            else:
                return {"status": "error", "message": "Unknown query type"}
            
            # Check for rate limiting
            if result.get('code') == 429:
                wait_time = 60 * (attempt + 1)
                print(f"Rate limited. Waiting {wait_time}s...")
                time.sleep(wait_time)
                continue
            
            return result
            
        except Exception as e:
            if attempt == max_retries - 1:
                return {"status": "error", "message": str(e)}
            time.sleep(5)
    
    return {"status": "error", "message": "Max retries exceeded"}
```

## Advanced Usage

### Combining Multiple Checks

```python
def comprehensive_ip_analysis(ip):
    """
    Perform comprehensive IP analysis.
    """
    vt = VirusTotalAnalyzer(api_key="your_key")
    
    result = vt.analyze_ip(ip)
    
    if result['status'] != 'success':
        return result
    
    analysis = {
        'ip': ip,
        'threat_level': 'unknown',
        'detections': result['stats']['malicious'],
        'reputation': result['reputation'],
        'country': result['country'],
        'asn': result['asn'],
        'owner': result['owner']
    }
    
    # Determine threat level
    if analysis['detections'] >= 10 or analysis['reputation'] < -50:
        analysis['threat_level'] = 'critical'
    elif analysis['detections'] >= 5 or analysis['reputation'] < -20:
        analysis['threat_level'] = 'high'
    elif analysis['detections'] >= 2 or analysis['reputation'] < 0:
        analysis['threat_level'] = 'medium'
    else:
        analysis['threat_level'] = 'low'
    
    return analysis
```

## See Also

- [AbuseIPDB Module](abuseipdb.md) - IP reputation checking
- [URLScan Module](urlscan.md) - URL and domain scanning
- [Main README](../README.md) - Project overview
