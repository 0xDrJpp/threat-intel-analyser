# Threat Intelligence Toolkit - Project Overview

## 📦 Package Structure

```
threat_intel_toolkit/
│
├── __init__.py                 # Package initialization and exports
├── __main__.py                 # CLI application entry point
├── setup.py                    # Package installation configuration
├── requirements.txt            # Python dependencies
├── README.md                   # Main project documentation
├── INSTALL.md                  # Installation guide
├── sample_iocs.txt            # Sample IoC file for testing
│
├── analyzers/                  # Threat intelligence service modules
│   ├── __init__.py            # Analyzers package initialization
│   ├── virustotal.py          # VirusTotal API integration
│   ├── abuseipdb.py           # AbuseIPDB API integration
│   └── urlscan.py             # URLScan.io API integration
│
├── utils/                      # Utility modules
│   ├── __init__.py            # Utils package initialization
│   ├── config.py              # Configuration management
│   └── report.py              # Report generation
│
└── docs/                       # Detailed documentation
    ├── virustotal.md          # VirusTotal module docs
    ├── abuseipdb.md           # AbuseIPDB module docs
    ├── urlscan.md             # URLScan module docs
    ├── configuration.md       # Configuration guide
    └── reports.md             # Report generation guide
```

## 🎯 Module Descriptions

### Core Modules

#### 1. **analyzers/virustotal.py**
**Purpose**: VirusTotal API integration for comprehensive threat analysis

**Key Functions**:
- `analyze_ip(ip_address)` - Analyze IP addresses
- `analyze_domain(domain)` - Analyze domains
- `analyze_url(url)` - Analyze URLs
- `analyze_hash(file_hash)` - Check file hashes (MD5/SHA1/SHA256)
- `upload_file(file_path)` - Upload files for scanning
- `scan_url(url)` - Submit URLs for scanning
- `get_scan_results(scan_id)` - Retrieve scan results

**How it Works**:
1. Initializes with VirusTotal API key
2. Makes RESTful API calls to VirusTotal API v3
3. Parses and structures response data
4. Returns standardized dictionary with analysis results
5. Includes error handling and status codes

**Use Cases**:
- Check if an IP/domain/URL is malicious
- Verify file hashes against known malware
- Upload suspicious files for analysis
- Get reputation scores and detection statistics

---

#### 2. **analyzers/abuseipdb.py**
**Purpose**: IP reputation checking via AbuseIPDB

**Key Functions**:
- `check_ip(ip_address, max_age_days, verbose)` - Check IP reputation
- `report_ip(ip_address, categories, comment)` - Report abusive IPs
- `get_blacklist(confidence_minimum, limit)` - Get blacklisted IPs
- `check_block(network)` - Check CIDR blocks (premium)
- `get_category_name(category_id)` - Get abuse category names

**How it Works**:
1. Queries AbuseIPDB database for IP abuse history
2. Returns abuse confidence score (0-100%)
3. Provides report count and category information
4. Includes geographic and ISP data
5. Supports submitting new abuse reports

**Use Cases**:
- Verify if an IP has abuse history
- Get abuse confidence scores for IPs
- Report malicious IPs to the community
- Download blacklists for firewall rules

---

#### 3. **analyzers/urlscan.py**
**Purpose**: URL and domain scanning via URLScan.io

**Key Functions**:
- `scan_url(url, visibility, tags, country)` - Submit URL for scanning
- `get_result(scan_id)` - Retrieve scan results
- `search(query)` - Search URLScan database
- `search_domain(domain)` - Search for domain scans
- `search_ip(ip_address)` - Search for IP-related scans
- `search_hash(file_hash)` - Search by resource hash
- `scan_and_wait(url)` - Submit and wait for results
- `get_quota()` - Check API usage

**How it Works**:
1. Submits URLs to URLScan.io for live scanning
2. Real browser loads the page and captures:
   - Screenshots
   - HTTP requests
   - DOM content
   - Resource hashes
   - Network connections
3. Returns security verdicts and analysis
4. Supports searching historical scans

**Use Cases**:
- Analyze suspicious URLs in real-time
- Get screenshots of phishing sites
- Track malware distribution URLs
- Search for domains/IPs in past scans

---

### Utility Modules

#### 4. **utils/config.py - ConfigManager**
**Purpose**: Centralized configuration and API key management

**Key Functions**:
- `__init__(config_file)` - Load configuration
- `get_api_key(service)` - Retrieve API key for a service
- `get_all_api_keys()` - Get all configured keys
- `has_api_key(service)` - Check if key exists
- `get_setting(key, default)` - Get configuration setting
- `create_sample_config()` - Generate sample config file
- `validate_config()` - Validate all API keys
- `print_config_status()` - Display configuration status

**How it Works**:
1. Searches for config file in home directory
2. Supports both INI and JSON formats
3. Loads API keys from config file
4. Overrides with environment variables if present
5. Provides validation and status checking

**Configuration Priority**:
1. Environment variables (highest)
2. Configuration file
3. Default values (lowest)

**Use Cases**:
- Store API keys securely
- Manage multiple configurations
- Switch between test/production keys
- Validate setup before running

---

#### 5. **utils/report.py - ReportGenerator**
**Purpose**: Generate formatted reports from analysis results

**Key Functions**:
- `add_result(result)` - Add analysis result
- `calculate_threat_score(result)` - Calculate 0-100 threat score
- `get_threat_level(score)` - Convert score to level (LOW/MEDIUM/HIGH/CRITICAL)
- `print_console_report(detailed)` - Print to console
- `generate_json_report(output_file)` - Export as JSON
- `generate_markdown_report(output_file)` - Export as Markdown
- `generate_summary_stats()` - Calculate statistics

**How it Works**:
1. Collects results from multiple analyzers
2. Aggregates data across services
3. Calculates weighted threat scores based on:
   - VirusTotal detections (40 points max)
   - AbuseIPDB confidence (30 points max)
   - URLScan verdict (30 points max)
4. Formats output in requested format
5. Provides summary statistics

**Threat Scoring Algorithm**:
```
Score = (VT_detections/VT_total * 40) + 
        (AbuseIPDB_confidence/100 * 30) + 
        (URLScan_malicious ? 30 : URLScan_score/100 * 30)

Levels:
  80-100: 🔴 CRITICAL
  60-79:  🟠 HIGH
  40-59:  🟡 MEDIUM
  20-39:  🟢 LOW
  0-19:   ⚪ MINIMAL
```

**Use Cases**:
- Generate human-readable reports
- Export data for SIEM integration
- Create documentation
- Track threat trends over time

---

### CLI Application

#### 6. **__main__.py**
**Purpose**: Command-line interface for the toolkit

**Key Functions**:
- `parse_arguments()` - Parse CLI arguments
- `load_indicators_from_file()` - Load IoC file
- `analyze_indicator()` - Analyze single indicator
- `main()` - Main application flow

**How it Works**:
1. Parses command-line arguments
2. Loads configuration (file or env vars)
3. Initializes requested analyzers
4. Processes indicators (single or batch)
5. Generates reports in specified format
6. Handles errors and rate limiting

**Command-Line Options**:
```bash
--setup                 # Create config file
--check-config         # Verify configuration
--ip IP                # Analyze IP address
--domain DOMAIN        # Analyze domain
--url URL              # Analyze URL
--hash HASH            # Analyze file hash
--file FILE            # Batch analysis from file
--output FILE          # Output file path
--format FORMAT        # Output format (console/json/markdown)
--services SERVICES    # Services to use (vt,abuse,urlscan)
--detailed             # Include detailed information
```

**Use Cases**:
- Quick IoC checks from command line
- Batch processing of indicators
- Integration with shell scripts
- Automated security workflows

---

## 🔄 Data Flow

### Single Indicator Analysis

```
User Input (IP/Domain/URL/Hash)
         ↓
   CLI Parser (__main__.py)
         ↓
   ConfigManager (loads API keys)
         ↓
   Analyzer Initialization
   ├─→ VirusTotalAnalyzer
   ├─→ AbuseIPDBAnalyzer
   └─→ URLScanAnalyzer
         ↓
   Parallel API Calls
   ├─→ VirusTotal API
   ├─→ AbuseIPDB API
   └─→ URLScan API
         ↓
   Response Processing
   (Each analyzer returns standardized dict)
         ↓
   ReportGenerator
   ├─→ Calculate threat scores
   ├─→ Aggregate results
   └─→ Format output
         ↓
   Output
   ├─→ Console (colored, formatted)
   ├─→ JSON (machine-readable)
   └─→ Markdown (documentation)
```

### Batch Analysis

```
IoC File (type,value per line)
         ↓
   load_indicators_from_file()
         ↓
   Loop through indicators
   ├─→ Determine type (ip/domain/url/hash)
   ├─→ Call appropriate analyzers
   ├─→ Rate limiting delay
   └─→ Store result
         ↓
   Aggregate all results
         ↓
   ReportGenerator
         ↓
   Output report + statistics
```

---

## 🧩 How Each Function Works

### VirusTotal: analyze_ip()

```python
def analyze_ip(self, ip_address: str) -> Dict:
    # 1. Construct API endpoint
    endpoint = f"{self.base_url}/ip_addresses/{ip_address}"
    
    # 2. Make GET request with API key
    response = requests.get(
        endpoint,
        headers={"x-apikey": self.api_key},
        timeout=self.timeout
    )
    
    # 3. Check response status
    if response.status_code == 200:
        # 4. Parse JSON response
        data = response.json()
        attributes = data["data"]["attributes"]
        
        # 5. Extract and structure data
        return {
            "status": "success",
            "stats": attributes["last_analysis_stats"],
            "reputation": attributes["reputation"],
            "country": attributes["country"],
            # ... more fields
        }
    
    # 6. Handle errors
    elif response.status_code == 404:
        return {"status": "not_found"}
    else:
        return {"status": "error", "code": response.status_code}
```

**Key Steps**:
1. Builds proper API endpoint URL
2. Sends authenticated request
3. Validates response status
4. Extracts relevant data from JSON
5. Returns standardized dictionary
6. Handles errors gracefully

---

### AbuseIPDB: check_ip()

```python
def check_ip(self, ip_address: str, max_age_days: int = 90) -> Dict:
    # 1. Prepare request parameters
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": max_age_days,
        "verbose": ""
    }
    
    # 2. Make API request
    response = requests.get(
        f"{self.base_url}/check",
        headers={"Key": self.api_key},
        params=params
    )
    
    # 3. Process response
    if response.status_code == 200:
        data = response.json()["data"]
        
        # 4. Return structured result
        return {
            "status": "success",
            "abuse_confidence_score": data["abuseConfidenceScore"],
            "total_reports": data["totalReports"],
            "country": data["countryCode"],
            # ... more fields
        }
```

**Key Steps**:
1. Builds query parameters
2. Makes authenticated API call
3. Parses confidence scores and reports
4. Returns abuse history and metadata

---

### URLScan: scan_url()

```python
def scan_url(self, url: str, visibility: str = "private") -> Dict:
    # 1. Prepare scan request
    data = {
        "url": url,
        "visibility": visibility
    }
    
    # 2. Submit scan
    response = requests.post(
        f"{self.base_url}/scan/",
        headers={"API-Key": self.api_key},
        json=data
    )
    
    # 3. Get scan ID
    if response.status_code == 200:
        result = response.json()
        
        return {
            "status": "success",
            "scan_id": result["uuid"],
            "result_url": result["result"],
            "message": "Scan submitted, wait 10-30 seconds"
        }
```

**Key Steps**:
1. Prepares scan request with visibility setting
2. Submits URL to URLScan.io
3. Returns scan ID and result URL
4. User waits for scan to complete, then retrieves results

---

### ConfigManager: Loading Configuration

```python
def _load_config(self) -> Dict:
    config = {"api_keys": {}}
    
    # 1. Check for config file
    if self.config_file.exists():
        # 2. Load from file (INI or JSON)
        config = self._load_ini_config()
    
    # 3. Override with environment variables
    config["api_keys"]["virustotal"] = os.getenv(
        "VT_API_KEY",
        config["api_keys"].get("virustotal", "")
    )
    
    # 4. Return merged configuration
    return config
```

**Key Steps**:
1. Looks for configuration file
2. Parses file (supports INI and JSON)
3. Checks environment variables
4. Environment variables take precedence
5. Returns complete configuration

---

### ReportGenerator: Threat Scoring

```python
def calculate_threat_score(self, result: Dict) -> int:
    score = 0
    
    # 1. VirusTotal scoring (0-40 points)
    if "virustotal" in result:
        vt = result["virustotal"]
        malicious = vt["stats"]["malicious"]
        total = sum(vt["stats"].values())
        if total > 0:
            detection_rate = malicious / total
            score += detection_rate * 40
    
    # 2. AbuseIPDB scoring (0-30 points)
    if "abuseipdb" in result:
        confidence = result["abuseipdb"]["abuse_confidence_score"]
        score += (confidence / 100) * 30
    
    # 3. URLScan scoring (0-30 points)
    if "urlscan" in result:
        if result["urlscan"]["malicious"]:
            score += 30
    
    # 4. Return capped score
    return min(int(score), 100)
```

**Key Steps**:
1. Aggregates data from all services
2. Weights each service's contribution
3. Calculates composite score (0-100)
4. Provides consistent risk assessment

---

## 📊 API Integration Details

### Authentication Methods

| Service | Method | Header/Param |
|---------|--------|--------------|
| VirusTotal | Header | `x-apikey: YOUR_KEY` |
| AbuseIPDB | Header | `Key: YOUR_KEY` |
| URLScan.io | Header | `API-Key: YOUR_KEY` |

### Response Handling

All analyzers follow this pattern:
```python
{
    "status": "success" | "error" | "not_found",
    # ... service-specific data ...
    "raw_response": {}  # Full API response
}
```

### Error Codes

- **401**: Invalid API key
- **429**: Rate limit exceeded
- **404**: Resource not found
- **500**: Server error

---

## 🎓 Learning Path

### For Beginners

1. **Start with CLI**:
   ```bash
   python -m threat_intel_toolkit --ip 8.8.8.8
   ```

2. **Try batch analysis**:
   ```bash
   python -m threat_intel_toolkit --file sample_iocs.txt
   ```

3. **Read single module docs**:
   - Start with [virustotal.md](docs/virustotal.md)

### For Python Developers

1. **Import and use modules**:
   ```python
   from threat_intel_toolkit.analyzers import VirusTotalAnalyzer
   vt = VirusTotalAnalyzer(api_key="key")
   result = vt.analyze_ip("1.2.3.4")
   ```

2. **Customize reports**:
   ```python
   from threat_intel_toolkit.utils import ReportGenerator
   reporter = ReportGenerator(results)
   reporter.print_console_report(detailed=True)
   ```

3. **Build custom workflows**:
   - Integrate with your existing tools
   - Create custom analyzers
   - Add new output formats

### For Security Researchers

1. **Automate investigations**:
   - Parse logs for IoCs
   - Analyze IoCs automatically
   - Generate reports

2. **Integrate with SIEM**:
   - Export JSON to Splunk/ELK
   - Create automated playbooks
   - Feed threat intelligence

3. **Extend functionality**:
   - Add new threat intel sources
   - Create custom scoring algorithms
   - Build dashboards

---

## 🔐 Security Best Practices

1. **API Key Management**:
   - Never commit keys to version control
   - Use environment variables in production
   - Rotate keys regularly
   - Use separate keys for dev/prod

2. **Rate Limiting**:
   - Respect API limits
   - Implement exponential backoff
   - Monitor usage quotas

3. **Data Privacy**:
   - Use private scans when analyzing sensitive URLs
   - Don't submit confidential files
   - Be aware data may be stored by services

4. **Defensive Use Only**:
   - This toolkit is for defensive security research
   - Don't use for malicious purposes
   - Comply with all applicable laws

---

## 📈 Performance Considerations

### API Latency

- **VirusTotal**: 500-1000ms per request
- **AbuseIPDB**: 200-500ms per request
- **URLScan.io**: 100-300ms (search), 10-30s (scan)

### Optimization Tips

1. **Parallel Requests** (if using programmatically):
   ```python
   import concurrent.futures
   
   with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
       vt_future = executor.submit(vt.analyze_ip, ip)
       abuse_future = executor.submit(abuse.check_ip, ip)
       results = [vt_future.result(), abuse_future.result()]
   ```

2. **Caching** (for repeated queries):
   ```python
   import functools
   
   @functools.lru_cache(maxsize=128)
   def cached_analysis(ip):
       return vt.analyze_ip(ip)
   ```

3. **Batch Processing**:
   - Process indicators in batches
   - Respect rate limits
   - Use appropriate delays

---

## 🎯 Common Use Cases

### 1. SIEM Alert Enrichment
```python
# Get IP from SIEM alert
suspicious_ip = "1.2.3.4"

# Enrich with threat intel
vt_data = vt.analyze_ip(suspicious_ip)
abuse_data = abuse.check_ip(suspicious_ip)

# Make decision
if vt_data['stats']['malicious'] > 5:
    block_ip(suspicious_ip)
```

### 2. Incident Response
```bash
# Extract IoCs from compromised host
./extract_iocs.sh compromised_host.log > iocs.txt

# Analyze all IoCs
python -m threat_intel_toolkit --file iocs.txt --output report.json

# Review high-risk indicators
cat report.json | jq '.results[] | select(.threat_score > 75)'
```

### 3. Threat Hunting
```python
# Search for domain in URLScan
urlscan_results = urlscan.search_domain("suspicious.com")

# Check all associated IPs
for result in urlscan_results['results']:
    ip = result['page']['ip']
    abuse_check = abuse.check_ip(ip)
    if abuse_check['abuse_confidence_score'] > 75:
        print(f"High-risk IP found: {ip}")
```

---

This modular architecture ensures:
- ✅ Clean separation of concerns
- ✅ Easy testing and debugging
- ✅ Simple extension with new services
- ✅ Flexible integration options
- ✅ Maintainable codebase
