"""
VirusTotal Analyzer Module
===========================

This module provides a comprehensive interface to the VirusTotal API v3.
Supports analysis of:
    - IP addresses
    - Domains
    - URLs
    - File hashes (MD5, SHA1, SHA256)
    - File uploads

Classes:
    VirusTotalAnalyzer: Main analyzer class for VirusTotal operations
"""

import requests
import base64
import time
from typing import Dict, Optional, BinaryIO


class VirusTotalAnalyzer:
    """
    VirusTotal API v3 Analyzer
    
    This class provides methods to interact with VirusTotal's API for
    analyzing various indicators of compromise (IoCs).
    
    Attributes:
        api_key (str): VirusTotal API key
        base_url (str): Base URL for VirusTotal API v3
        timeout (int): Request timeout in seconds
        
    Rate Limits (Free Tier):
        - 4 requests per minute
        - 500 requests per day
    """
    
    def __init__(self, api_key: str, timeout: int = 30):
        """
        Initialize VirusTotal analyzer.
        
        Args:
            api_key: VirusTotal API key
            timeout: Request timeout in seconds (default: 30)
        """
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3"
        self.timeout = timeout
        self._headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json"
        }
    
    def analyze_ip(self, ip_address: str) -> Dict:
        """
        Analyze an IP address.
        
        This method queries VirusTotal for information about an IP address,
        including:
        - Detection statistics from security vendors
        - Reputation score
        - Geographic location
        - Associated domains
        - Communication history
        
        Args:
            ip_address: IP address to analyze (e.g., "8.8.8.8")
            
        Returns:
            Dictionary containing analysis results with the following structure:
            {
                "status": "success" or "error",
                "ip": str,
                "stats": {
                    "malicious": int,
                    "suspicious": int,
                    "harmless": int,
                    "undetected": int
                },
                "reputation": int,
                "country": str,
                "asn": int,
                "owner": str,
                "last_analysis_date": str,
                "total_votes": {
                    "harmless": int,
                    "malicious": int
                }
            }
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> result = vt.analyze_ip("1.2.3.4")
            >>> print(f"Malicious detections: {result['stats']['malicious']}")
        """
        try:
            endpoint = f"{self.base_url}/ip_addresses/{ip_address}"
            response = requests.get(
                endpoint,
                headers=self._headers,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                
                return {
                    "status": "success",
                    "ip": ip_address,
                    "stats": attributes.get("last_analysis_stats", {}),
                    "reputation": attributes.get("reputation", 0),
                    "country": attributes.get("country", "Unknown"),
                    "asn": attributes.get("asn", 0),
                    "owner": attributes.get("as_owner", "Unknown"),
                    "last_analysis_date": attributes.get("last_analysis_date", ""),
                    "total_votes": attributes.get("total_votes", {}),
                    "raw_response": data
                }
            elif response.status_code == 404:
                return {
                    "status": "not_found",
                    "ip": ip_address,
                    "message": "IP address not found in VirusTotal database"
                }
            else:
                return {
                    "status": "error",
                    "ip": ip_address,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "ip": ip_address,
                "message": str(e)
            }
    
    def analyze_domain(self, domain: str) -> Dict:
        """
        Analyze a domain name.
        
        Retrieves comprehensive information about a domain including:
        - Security vendor detections
        - Domain reputation
        - WHOIS information
        - DNS records
        - Related malware samples
        
        Args:
            domain: Domain name to analyze (e.g., "example.com")
            
        Returns:
            Dictionary containing analysis results:
            {
                "status": "success" or "error",
                "domain": str,
                "stats": dict,
                "reputation": int,
                "categories": dict,
                "creation_date": int,
                "last_update_date": int,
                "popularity_ranks": dict,
                "total_votes": dict
            }
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> result = vt.analyze_domain("malicious-site.com")
            >>> if result['stats']['malicious'] > 0:
            ...     print("Domain flagged as malicious!")
        """
        try:
            endpoint = f"{self.base_url}/domains/{domain}"
            response = requests.get(
                endpoint,
                headers=self._headers,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                
                return {
                    "status": "success",
                    "domain": domain,
                    "stats": attributes.get("last_analysis_stats", {}),
                    "reputation": attributes.get("reputation", 0),
                    "categories": attributes.get("categories", {}),
                    "creation_date": attributes.get("creation_date", 0),
                    "last_update_date": attributes.get("last_update_date", 0),
                    "popularity_ranks": attributes.get("popularity_ranks", {}),
                    "total_votes": attributes.get("total_votes", {}),
                    "raw_response": data
                }
            elif response.status_code == 404:
                return {
                    "status": "not_found",
                    "domain": domain,
                    "message": "Domain not found in VirusTotal database"
                }
            else:
                return {
                    "status": "error",
                    "domain": domain,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "domain": domain,
                "message": str(e)
            }
    
    def analyze_url(self, url: str) -> Dict:
        """
        Analyze a URL.
        
        Submits a URL for analysis and retrieves detection results from
        multiple security vendors.
        
        Args:
            url: URL to analyze (e.g., "https://example.com/page")
            
        Returns:
            Dictionary containing analysis results:
            {
                "status": "success" or "error",
                "url": str,
                "stats": dict,
                "scan_id": str,
                "permalink": str
            }
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> result = vt.analyze_url("https://suspicious-site.com")
            >>> print(f"Detections: {result['stats']['malicious']}")
        """
        try:
            # First, try to get existing analysis
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            endpoint = f"{self.base_url}/urls/{url_id}"
            
            response = requests.get(
                endpoint,
                headers=self._headers,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                
                return {
                    "status": "success",
                    "url": url,
                    "stats": attributes.get("last_analysis_stats", {}),
                    "scan_id": data.get("data", {}).get("id", ""),
                    "permalink": f"https://www.virustotal.com/gui/url/{url_id}",
                    "last_analysis_date": attributes.get("last_analysis_date", ""),
                    "total_votes": attributes.get("total_votes", {}),
                    "raw_response": data
                }
            else:
                # URL not found, submit for scanning
                return self.scan_url(url)
                
        except Exception as e:
            return {
                "status": "error",
                "url": url,
                "message": str(e)
            }
    
    def scan_url(self, url: str) -> Dict:
        """
        Submit a URL for scanning.
        
        Submits a new URL to VirusTotal for analysis. The URL will be
        queued for scanning and results will be available after a short delay.
        
        Args:
            url: URL to scan
            
        Returns:
            Dictionary with scan submission details:
            {
                "status": "success",
                "url": str,
                "scan_id": str,
                "permalink": str,
                "message": str
            }
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> result = vt.scan_url("https://newsite.com")
            >>> print(f"Scan ID: {result['scan_id']}")
            >>> # Wait 30 seconds then check analyze_url()
        """
        try:
            endpoint = f"{self.base_url}/urls"
            data = {"url": url}
            
            response = requests.post(
                endpoint,
                headers=self._headers,
                data=data,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                result = response.json()
                scan_id = result.get("data", {}).get("id", "")
                
                return {
                    "status": "success",
                    "url": url,
                    "scan_id": scan_id,
                    "permalink": f"https://www.virustotal.com/gui/url/{scan_id}",
                    "message": "URL submitted for scanning. Check results in 30-60 seconds."
                }
            else:
                return {
                    "status": "error",
                    "url": url,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "url": url,
                "message": str(e)
            }
    
    def analyze_hash(self, file_hash: str) -> Dict:
        """
        Analyze a file hash (MD5, SHA1, or SHA256).
        
        Retrieves analysis results for a file identified by its hash.
        Useful for checking if a file hash has been previously analyzed.
        
        Args:
            file_hash: File hash (MD5, SHA-1, or SHA-256)
            
        Returns:
            Dictionary containing file analysis results:
            {
                "status": "success" or "error",
                "hash": str,
                "stats": dict,
                "file_type": str,
                "file_size": int,
                "names": list,
                "reputation": int,
                "signature_info": dict
            }
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> hash_md5 = "44d88612fea8a8f36de82e1278abb02f"
            >>> result = vt.analyze_hash(hash_md5)
            >>> if result['stats']['malicious'] > 5:
            ...     print("File is likely malicious!")
        """
        try:
            endpoint = f"{self.base_url}/files/{file_hash}"
            response = requests.get(
                endpoint,
                headers=self._headers,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                
                return {
                    "status": "success",
                    "hash": file_hash,
                    "stats": attributes.get("last_analysis_stats", {}),
                    "file_type": attributes.get("type_description", "Unknown"),
                    "file_size": attributes.get("size", 0),
                    "names": attributes.get("names", []),
                    "reputation": attributes.get("reputation", 0),
                    "signature_info": attributes.get("signature_info", {}),
                    "md5": attributes.get("md5", ""),
                    "sha1": attributes.get("sha1", ""),
                    "sha256": attributes.get("sha256", ""),
                    "last_analysis_date": attributes.get("last_analysis_date", ""),
                    "total_votes": attributes.get("total_votes", {}),
                    "raw_response": data
                }
            elif response.status_code == 404:
                return {
                    "status": "not_found",
                    "hash": file_hash,
                    "message": "File hash not found in VirusTotal database"
                }
            else:
                return {
                    "status": "error",
                    "hash": file_hash,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "hash": file_hash,
                "message": str(e)
            }
    
    def upload_file(self, file_path: str) -> Dict:
        """
        Upload a file for analysis.
        
        Uploads a file to VirusTotal for scanning. Maximum file size is
        32MB for free accounts, 650MB for premium accounts.
        
        Args:
            file_path: Path to the file to upload
            
        Returns:
            Dictionary with upload results:
            {
                "status": "success",
                "scan_id": str,
                "permalink": str,
                "message": str
            }
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> result = vt.upload_file("/path/to/suspicious.exe")
            >>> print(f"File uploaded. Scan ID: {result['scan_id']}")
        """
        try:
            endpoint = f"{self.base_url}/files"
            
            with open(file_path, 'rb') as f:
                files = {'file': f}
                response = requests.post(
                    endpoint,
                    headers={"x-apikey": self.api_key},
                    files=files,
                    timeout=300  # Longer timeout for uploads
                )
            
            if response.status_code == 200:
                result = response.json()
                scan_id = result.get("data", {}).get("id", "")
                
                return {
                    "status": "success",
                    "file_path": file_path,
                    "scan_id": scan_id,
                    "permalink": f"https://www.virustotal.com/gui/file/{scan_id}",
                    "message": "File uploaded successfully. Analysis may take several minutes."
                }
            else:
                return {
                    "status": "error",
                    "file_path": file_path,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except FileNotFoundError:
            return {
                "status": "error",
                "file_path": file_path,
                "message": "File not found"
            }
        except Exception as e:
            return {
                "status": "error",
                "file_path": file_path,
                "message": str(e)
            }
    
    def get_scan_results(self, scan_id: str) -> Dict:
        """
        Retrieve scan results by scan ID.
        
        Fetches the results of a previously submitted file or URL scan.
        
        Args:
            scan_id: Scan ID returned from upload_file() or scan_url()
            
        Returns:
            Dictionary containing scan results
            
        Example:
            >>> vt = VirusTotalAnalyzer(api_key="your_key")
            >>> result = vt.get_scan_results("scan_id_here")
        """
        try:
            endpoint = f"{self.base_url}/analyses/{scan_id}"
            response = requests.get(
                endpoint,
                headers=self._headers,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                
                return {
                    "status": "success",
                    "scan_id": scan_id,
                    "scan_status": attributes.get("status", "unknown"),
                    "stats": attributes.get("stats", {}),
                    "results": attributes.get("results", {}),
                    "raw_response": data
                }
            else:
                return {
                    "status": "error",
                    "scan_id": scan_id,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "scan_id": scan_id,
                "message": str(e)
            }
