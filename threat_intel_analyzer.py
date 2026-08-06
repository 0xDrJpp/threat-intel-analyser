#!/usr/bin/env python3
"""
Threat Intelligence Aggregator
Analyzes IPs, domains, and URLs across multiple threat intelligence platforms
"""

import requests
import time
import argparse
import ipaddress
import re
import os
from datetime import datetime
from typing import Dict, List, Optional
from urllib.parse import urlparse

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_IP_CHARSET_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def _validate_ip(value: str) -> str:
    """Raise ValueError unless value is a well-formed, public IPv4/IPv6 address"""
    if not _IP_CHARSET_RE.match(value):
        raise ValueError(f"Invalid IP address: {value}")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"Invalid IP address: {value}")
    if (parsed.is_private or parsed.is_loopback or parsed.is_link_local
            or parsed.is_reserved or parsed.is_multicast or parsed.is_unspecified):
        raise ValueError(f"IP address is not a routable public address: {value}")
    return str(parsed)


def _validate_domain(value: str) -> str:
    """Raise ValueError unless value is a well-formed domain name"""
    if not _DOMAIN_RE.match(value):
        raise ValueError(f"Invalid domain name: {value}")
    return value


def _validate_url(value: str) -> str:
    """Raise ValueError unless value is a well-formed http(s) URL"""
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid URL: {value}")
    return value


def _validate_output_path(path: str) -> str:
    """Resolve path and raise ValueError if it escapes the current working directory"""
    base_dir = os.getcwd()
    full_path = os.path.abspath(os.path.join(base_dir, path))
    if os.path.commonpath([base_dir, full_path]) != base_dir:
        raise ValueError(f"Output path must be within the current working directory: {path}")
    return full_path


class ThreatIntelAnalyzer:
    def __init__(self, vt_api_key: str, abuseipdb_api_key: str, urlscan_api_key: str):
        """Initialize with API keys for each service"""
        self.vt_api_key = vt_api_key
        self.abuseipdb_api_key = abuseipdb_api_key
        self.urlscan_api_key = urlscan_api_key
        
        self.vt_base_url = "https://www.virustotal.com/api/v3"
        self.abuseipdb_base_url = "https://api.abuseipdb.com/api/v2"
        self.urlscan_base_url = "https://urlscan.io/api/v1"
        
    def analyze_ip(self, ip_address: str) -> Dict:
        """Analyze an IP address across all platforms"""
        print(f"\n{'='*60}")
        print(f"Analyzing IP: {ip_address}")
        print(f"{'='*60}")

        try:
            ip_address = _validate_ip(ip_address)
        except ValueError as e:
            print(f"  Error: {e}")
            return {"indicator": ip_address, "type": "ip", "timestamp": datetime.now().isoformat(),
                    "status": "error", "message": str(e)}

        results = {
            "indicator": ip_address,
            "type": "ip",
            "timestamp": datetime.now().isoformat(),
            "virustotal": self._check_ip_virustotal(ip_address),
            "abuseipdb": self._check_ip_abuseipdb(ip_address),
        }
        
        return results
    
    def analyze_domain(self, domain: str) -> Dict:
        """Analyze a domain across all platforms"""
        print(f"\n{'='*60}")
        print(f"Analyzing Domain: {domain}")
        print(f"{'='*60}")

        try:
            domain = _validate_domain(domain)
        except ValueError as e:
            print(f"  Error: {e}")
            return {"indicator": domain, "type": "domain", "timestamp": datetime.now().isoformat(),
                    "status": "error", "message": str(e)}

        results = {
            "indicator": domain,
            "type": "domain",
            "timestamp": datetime.now().isoformat(),
            "virustotal": self._check_domain_virustotal(domain),
            "urlscan": self._check_domain_urlscan(domain),
        }
        
        return results
    
    def analyze_url(self, url: str) -> Dict:
        """Analyze a URL across all platforms"""
        print(f"\n{'='*60}")
        print(f"Analyzing URL: {url}")
        print(f"{'='*60}")

        try:
            url = _validate_url(url)
        except ValueError as e:
            print(f"  Error: {e}")
            return {"indicator": url, "type": "url", "timestamp": datetime.now().isoformat(),
                    "status": "error", "message": str(e)}

        results = {
            "indicator": url,
            "type": "url",
            "timestamp": datetime.now().isoformat(),
            "virustotal": self._check_url_virustotal(url),
            "urlscan": self._scan_url_urlscan(url),
        }
        
        return results
    
    def _check_ip_virustotal(self, ip: str) -> Dict:
        """Check IP reputation on VirusTotal"""
        try:
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(
                f"{self.vt_base_url}/ip_addresses/{ip}",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                
                result = {
                    "status": "success",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": data.get("data", {}).get("attributes", {}).get("reputation", 0),
                    "country": data.get("data", {}).get("attributes", {}).get("country", "Unknown"),
                }
                
                print(f"\n[VirusTotal IP]")
                print(f"  Malicious: {result['malicious']}")
                print(f"  Suspicious: {result['suspicious']}")
                print(f"  Country: {result['country']}")
                print(f"  Reputation: {result['reputation']}")
                
                return result
            else:
                return {"status": "error", "message": f"HTTP {response.status_code}"}
                
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def _check_domain_virustotal(self, domain: str) -> Dict:
        """Check domain reputation on VirusTotal"""
        try:
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(
                f"{self.vt_base_url}/domains/{domain}",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                
                result = {
                    "status": "success",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": data.get("data", {}).get("attributes", {}).get("reputation", 0),
                    "categories": data.get("data", {}).get("attributes", {}).get("categories", {}),
                }
                
                print(f"\n[VirusTotal Domain]")
                print(f"  Malicious: {result['malicious']}")
                print(f"  Suspicious: {result['suspicious']}")
                print(f"  Reputation: {result['reputation']}")
                
                return result
            else:
                return {"status": "error", "message": f"HTTP {response.status_code}"}
                
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def _check_url_virustotal(self, url: str) -> Dict:
        """Check URL reputation on VirusTotal"""
        try:
            headers = {"x-apikey": self.vt_api_key}
            
            # First, get the URL ID
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            
            response = requests.get(
                f"{self.vt_base_url}/urls/{url_id}",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                
                result = {
                    "status": "success",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                }
                
                print(f"\n[VirusTotal URL]")
                print(f"  Malicious: {result['malicious']}")
                print(f"  Suspicious: {result['suspicious']}")
                
                return result
            else:
                return {"status": "error", "message": f"HTTP {response.status_code}"}
                
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def _check_ip_abuseipdb(self, ip: str) -> Dict:
        """Check IP reputation on AbuseIPDB"""
        try:
            headers = {
                "Key": self.abuseipdb_api_key,
                "Accept": "application/json"
            }
            
            params = {
                "ipAddress": ip,
                "maxAgeInDays": 90,
                "verbose": ""
            }
            
            response = requests.get(
                f"{self.abuseipdb_base_url}/check",
                headers=headers,
                params=params,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                ip_data = data.get("data", {})
                
                result = {
                    "status": "success",
                    "abuse_confidence_score": ip_data.get("abuseConfidenceScore", 0),
                    "total_reports": ip_data.get("totalReports", 0),
                    "country_code": ip_data.get("countryCode", "Unknown"),
                    "is_whitelisted": ip_data.get("isWhitelisted", False),
                    "domain": ip_data.get("domain", ""),
                }
                
                print(f"\n[AbuseIPDB]")
                print(f"  Abuse Confidence: {result['abuse_confidence_score']}%")
                print(f"  Total Reports: {result['total_reports']}")
                print(f"  Country: {result['country_code']}")
                print(f"  Whitelisted: {result['is_whitelisted']}")
                
                return result
            else:
                return {"status": "error", "message": f"HTTP {response.status_code}"}
                
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def _check_domain_urlscan(self, domain: str) -> Dict:
        """Search for domain scans on URLscan.io"""
        try:
            headers = {"API-Key": self.urlscan_api_key}
            
            response = requests.get(
                f"{self.urlscan_base_url}/search/?q=domain:{domain}",
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                results = data.get("results", [])
                
                if results:
                    latest = results[0]
                    result = {
                        "status": "success",
                        "total_scans": len(results),
                        "latest_scan": {
                            "url": latest.get("page", {}).get("url", ""),
                            "country": latest.get("page", {}).get("country", ""),
                            "server": latest.get("page", {}).get("server", ""),
                            "malicious": latest.get("verdicts", {}).get("overall", {}).get("malicious", False),
                        }
                    }
                else:
                    result = {
                        "status": "success",
                        "total_scans": 0,
                        "message": "No scans found"
                    }
                
                print(f"\n[URLscan.io Domain Search]")
                print(f"  Total Scans Found: {result['total_scans']}")
                if result['total_scans'] > 0:
                    print(f"  Latest Malicious: {result['latest_scan']['malicious']}")
                
                return result
            else:
                return {"status": "error", "message": f"HTTP {response.status_code}"}
                
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def _scan_url_urlscan(self, url: str) -> Dict:
        """Submit URL for scanning on URLscan.io"""
        try:
            headers = {
                "API-Key": self.urlscan_api_key,
                "Content-Type": "application/json"
            }
            
            data = {
                "url": url,
                "visibility": "private"  # Use "public" for public scans
            }
            
            response = requests.post(
                f"{self.urlscan_base_url}/scan/",
                headers=headers,
                json=data,
                timeout=10
            )
            
            if response.status_code == 200:
                result_data = response.json()
                
                result = {
                    "status": "success",
                    "message": "Scan submitted",
                    "scan_id": result_data.get("uuid"),
                    "result_url": result_data.get("result"),
                }
                
                print(f"\n[URLscan.io Scan]")
                print(f"  Status: Scan submitted")
                print(f"  Result URL: {result['result_url']}")
                print(f"  Note: Wait 10-30 seconds then check the result URL")
                
                return result
            else:
                return {"status": "error", "message": f"HTTP {response.status_code}"}
                
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def batch_analyze(self, indicators: List[Dict]) -> List[Dict]:
        """Analyze multiple indicators"""
        results = []
        
        for indicator in indicators:
            ioc_type = indicator.get("type")
            value = indicator.get("value")
            
            if ioc_type == "ip":
                result = self.analyze_ip(value)
            elif ioc_type == "domain":
                result = self.analyze_domain(value)
            elif ioc_type == "url":
                result = self.analyze_url(value)
            else:
                print(f"Unknown type: {ioc_type}")
                continue
            
            results.append(result)
            
            # Rate limiting - be respectful to APIs
            time.sleep(1)
        
        return results
    
    def generate_markdown_report(self, results: List[Dict]) -> str:
        """Build a Markdown-formatted report string from analysis results"""
        report_lines = ["# Threat Intelligence Report", "", f"Generated: {datetime.now().isoformat()}", ""]

        for result in results:
            indicator = result.get("indicator")
            ioc_type = result.get("type")

            report_lines.append(f"## {indicator} ({ioc_type})")
            report_lines.append("")

            if result.get("status") == "error":
                report_lines.append(f"**Error:** {result.get('message', 'Unknown error')}")
                report_lines.append("")
                continue

            report_lines.append(f"**Threat Level:** {self._calculate_threat_level(result)}")
            report_lines.append("")

            if ioc_type == "ip":
                vt = result.get("virustotal", {})
                abuse = result.get("abuseipdb", {})

                if vt.get("status") == "success":
                    report_lines.append("### VirusTotal")
                    report_lines.append(f"- Detections: {vt.get('malicious', 0)}/{vt.get('malicious', 0) + vt.get('harmless', 0)}")
                    report_lines.append(f"- Suspicious: {vt.get('suspicious', 0)}")
                    report_lines.append(f"- Reputation: {vt.get('reputation', 0)}")
                    report_lines.append(f"- Country: {vt.get('country', 'Unknown')}")
                    report_lines.append("")

                if abuse.get("status") == "success":
                    report_lines.append("### AbuseIPDB")
                    report_lines.append(f"- Abuse Confidence Score: {abuse.get('abuse_confidence_score', 0)}%")
                    report_lines.append(f"- Total Reports: {abuse.get('total_reports', 0)}")
                    report_lines.append(f"- Country: {abuse.get('country_code', 'Unknown')}")
                    report_lines.append(f"- Whitelisted: {abuse.get('is_whitelisted', False)}")
                    report_lines.append("")

            elif ioc_type in ["domain", "url"]:
                vt = result.get("virustotal", {})

                if vt.get("status") == "success":
                    report_lines.append("### VirusTotal")
                    report_lines.append(f"- Detections: {vt.get('malicious', 0)}/{vt.get('malicious', 0) + vt.get('harmless', 0)}")
                    report_lines.append(f"- Suspicious: {vt.get('suspicious', 0)}")
                    report_lines.append("")

                urlscan = result.get("urlscan", {})
                if urlscan.get("status") == "success":
                    report_lines.append("### URLscan.io")
                    if ioc_type == "domain":
                        report_lines.append(f"- Total Scans Found: {urlscan.get('total_scans', 0)}")
                        latest = urlscan.get("latest_scan")
                        if latest:
                            report_lines.append(f"- Latest Scan URL: {latest.get('url', '')}")
                            report_lines.append(f"- Latest Scan Malicious: {latest.get('malicious', False)}")
                    else:
                        report_lines.append(f"- Scan Result URL: {urlscan.get('result_url', '')}")
                    report_lines.append("")

            report_lines.append("---")
            report_lines.append("")

        return "\n".join(report_lines)

    def generate_report(self, results: List[Dict], output_file: str = None):
        """Print a summary report to the console and optionally save it as Markdown"""
        print(f"\n{'='*60}")
        print("SUMMARY REPORT")
        print(f"{'='*60}\n")

        for result in results:
            indicator = result.get("indicator")
            ioc_type = result.get("type")

            print(f"\nIndicator: {indicator} ({ioc_type})")
            print("-" * 40)

            if result.get("status") == "error":
                print(f"  Error: {result.get('message', 'Unknown error')}")
                continue

            print(f"Threat Level: {self._calculate_threat_level(result)}")

            if ioc_type == "ip":
                vt = result.get("virustotal", {})
                abuse = result.get("abuseipdb", {})

                if vt.get("status") == "success":
                    print(f"  VT Detections: {vt.get('malicious', 0)}/{vt.get('malicious', 0) + vt.get('harmless', 0)}")

                if abuse.get("status") == "success":
                    print(f"  AbuseIPDB Score: {abuse.get('abuse_confidence_score', 0)}%")

            elif ioc_type in ["domain", "url"]:
                vt = result.get("virustotal", {})

                if vt.get("status") == "success":
                    print(f"  VT Detections: {vt.get('malicious', 0)}/{vt.get('malicious', 0) + vt.get('harmless', 0)}")

        # Save to file if specified
        if output_file:
            try:
                safe_output_file = _validate_output_path(output_file)
            except ValueError as e:
                print(f"\n\nError: {e}")
                return
            with open(safe_output_file, 'w') as f:
                f.write(self.generate_markdown_report(results))
            print(f"\n\nFull results saved to: {safe_output_file}")
    
    def _calculate_threat_level(self, result: Dict) -> str:
        """Calculate overall threat level based on all sources"""
        score = 0
        
        vt = result.get("virustotal", {})
        if vt.get("status") == "success":
            malicious = vt.get("malicious", 0)
            if malicious >= 5:
                score += 3
            elif malicious >= 2:
                score += 2
            elif malicious >= 1:
                score += 1
        
        abuse = result.get("abuseipdb", {})
        if abuse.get("status") == "success":
            confidence = abuse.get("abuse_confidence_score", 0)
            if confidence >= 75:
                score += 3
            elif confidence >= 50:
                score += 2
            elif confidence >= 25:
                score += 1
        
        if score >= 4:
            return "🔴 HIGH"
        elif score >= 2:
            return "🟡 MEDIUM"
        else:
            return "🟢 LOW"


def main():
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Analyzer - Automate IoC investigations"
    )
    
    parser.add_argument("--vt-key", required=True, help="VirusTotal API key")
    parser.add_argument("--abuse-key", required=True, help="AbuseIPDB API key")
    parser.add_argument("--urlscan-key", required=True, help="URLscan.io API key")
    
    parser.add_argument("--ip", help="Single IP address to analyze")
    parser.add_argument("--domain", help="Single domain to analyze")
    parser.add_argument("--url", help="Single URL to analyze")
    
    parser.add_argument("--file", help="File with IoCs (one per line, format: type,value)")
    parser.add_argument("--output", help="Output file for results (Markdown)")
    
    args = parser.parse_args()
    
    analyzer = ThreatIntelAnalyzer(
        vt_api_key=args.vt_key,
        abuseipdb_api_key=args.abuse_key,
        urlscan_api_key=args.urlscan_key
    )
    
    results = []
    
    # Single indicator analysis
    if args.ip:
        results.append(analyzer.analyze_ip(args.ip))
    elif args.domain:
        results.append(analyzer.analyze_domain(args.domain))
    elif args.url:
        results.append(analyzer.analyze_url(args.url))
    
    # Batch analysis from file
    elif args.file:
        indicators = []
        with open(args.file, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split(",")
                    if len(parts) == 2:
                        indicators.append({
                            "type": parts[0].strip(),
                            "value": parts[1].strip()
                        })
        
        results = analyzer.batch_analyze(indicators)
    
    else:
        print("Error: Provide --ip, --domain, --url, or --file")
        return
    
    # Generate report
    if results:
        analyzer.generate_report(results, args.output)



if __name__ == "__main__":
    main()
