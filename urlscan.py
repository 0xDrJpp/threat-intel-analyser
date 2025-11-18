"""
URLScan.io Analyzer Module
===========================

This module provides an interface to the URLScan.io API for analyzing
URLs, domains, and retrieving scan results.

URLScan.io is a service that analyzes websites and provides detailed
information about their content, resources, and potential threats.

Classes:
    URLScanAnalyzer: Main analyzer class for URLScan.io operations
"""

import requests
import time
from typing import Dict, List, Optional


class URLScanAnalyzer:
    """
    URLScan.io API Analyzer
    
    This class provides methods to submit URLs for scanning, search for
    existing scans, and retrieve detailed scan results.
    
    Attributes:
        api_key (str): URLScan.io API key
        base_url (str): Base URL for URLScan.io API
        timeout (int): Request timeout in seconds
        
    Rate Limits (Free Tier):
        - 50 scan submissions per day
        - Unlimited searches
        - 100 API calls per minute
    """
    
    def __init__(self, api_key: str, timeout: int = 30):
        """
        Initialize URLScan analyzer.
        
        Args:
            api_key: URLScan.io API key
            timeout: Request timeout in seconds (default: 30)
        """
        self.api_key = api_key
        self.base_url = "https://urlscan.io/api/v1"
        self.timeout = timeout
        self._headers = {
            "API-Key": self.api_key,
            "Content-Type": "application/json"
        }
    
    def scan_url(self, url: str, visibility: str = "private", 
                 tags: List[str] = None, country: str = None) -> Dict:
        """
        Submit a URL for scanning.
        
        Submits a URL to URLScan.io for comprehensive analysis. The scan
        will load the page in a real browser and capture screenshots,
        DOM content, HTTP requests, and more.
        
        Args:
            url: URL to scan (must include http:// or https://)
            visibility: "public", "unlisted", or "private" (default: "private")
            tags: Optional list of tags for categorization
            country: Optional country code for scan origin (e.g., "us", "de", "jp")
            
        Returns:
            Dictionary containing scan submission details:
            {
                "status": "success" or "error",
                "url": str,
                "scan_id": str,
                "api_url": str,
                "result_url": str,
                "visibility": str,
                "message": str
            }
            
        Visibility Options:
            - public: Visible to everyone, indexed by search engines
            - unlisted: Not indexed, but accessible via direct link
            - private: Only visible to you (requires authentication)
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> result = scanner.scan_url("https://example.com", visibility="private")
            >>> print(f"Scan ID: {result['scan_id']}")
            >>> print(f"View results: {result['result_url']}")
            >>> # Wait 10-30 seconds then call get_result()
        """
        try:
            endpoint = f"{self.base_url}/scan/"
            
            data = {
                "url": url,
                "visibility": visibility
            }
            
            if tags:
                data["tags"] = tags
            
            if country:
                data["country"] = country
            
            response = requests.post(
                endpoint,
                headers=self._headers,
                json=data,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                result = response.json()
                
                return {
                    "status": "success",
                    "url": url,
                    "scan_id": result.get("uuid", ""),
                    "api_url": result.get("api", ""),
                    "result_url": result.get("result", ""),
                    "visibility": result.get("visibility", visibility),
                    "message": "Scan submitted successfully. Results available in 10-30 seconds."
                }
            elif response.status_code == 429:
                return {
                    "status": "error",
                    "url": url,
                    "message": "Rate limit exceeded. You've reached your daily scan limit."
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
    
    def get_result(self, scan_id: str) -> Dict:
        """
        Retrieve scan results by scan ID.
        
        Fetches detailed results for a previously submitted scan. Results
        include screenshots, page data, HTTP requests, domain info, and
        security verdicts.
        
        Args:
            scan_id: UUID of the scan (returned from scan_url())
            
        Returns:
            Dictionary containing comprehensive scan results:
            {
                "status": "success" or "error",
                "scan_id": str,
                "task": dict,          # Scan metadata
                "page": dict,          # Page information
                "lists": dict,         # IPs, domains, hashes, URLs
                "verdicts": dict,      # Security assessment
                "screenshot": str,     # Screenshot URL
                "dom": str            # DOM content URL
            }
            
        Verdicts Structure:
            {
                "overall": {
                    "score": int (0-100),
                    "malicious": bool,
                    "categories": list
                },
                "urlscan": {...},
                "engines": {...},
                "community": {...}
            }
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> result = scanner.get_result("scan-uuid-here")
            >>> if result['verdicts']['overall']['malicious']:
            ...     print("URL is malicious!")
            >>> print(f"Screenshot: {result['screenshot']}")
        """
        try:
            endpoint = f"{self.base_url}/result/{scan_id}/"
            
            # Don't send API key header for result retrieval
            response = requests.get(
                endpoint,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                
                # Extract key information
                task = data.get("task", {})
                page = data.get("page", {})
                lists = data.get("lists", {})
                verdicts = data.get("verdicts", {})
                
                return {
                    "status": "success",
                    "scan_id": scan_id,
                    "url": task.get("url", ""),
                    "scan_time": task.get("time", ""),
                    "page_title": page.get("title", ""),
                    "page_url": page.get("url", ""),
                    "domain": page.get("domain", ""),
                    "ip": page.get("ip", ""),
                    "country": page.get("country", ""),
                    "server": page.get("server", ""),
                    "asn": page.get("asn", ""),
                    "malicious": verdicts.get("overall", {}).get("malicious", False),
                    "score": verdicts.get("overall", {}).get("score", 0),
                    "categories": verdicts.get("overall", {}).get("categories", []),
                    "verdicts": verdicts,
                    "ips": lists.get("ips", []),
                    "domains": lists.get("domains", []),
                    "urls": lists.get("urls", []),
                    "hashes": lists.get("hashes", []),
                    "screenshot": f"https://urlscan.io/screenshots/{scan_id}.png",
                    "dom_url": task.get("domURL", ""),
                    "raw_response": data
                }
            elif response.status_code == 404:
                return {
                    "status": "not_found",
                    "scan_id": scan_id,
                    "message": "Scan not found or still processing. Wait 10-30 seconds and retry."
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
    
    def search(self, query: str, size: int = 100) -> Dict:
        """
        Search URLScan.io database.
        
        Search for scans matching specific criteria. Supports advanced
        search operators for precise queries.
        
        Args:
            query: Search query (see search operators below)
            size: Number of results to return (max: 10000, default: 100)
            
        Returns:
            Dictionary containing search results:
            {
                "status": "success" or "error",
                "query": str,
                "total": int,
                "results": list of dicts
            }
            
        Search Operators:
            - domain:example.com       # Exact domain match
            - page.domain:*.example.com # Wildcard domain match
            - ip:1.2.3.4              # Specific IP
            - hash:abc123             # Resource hash (SHA256)
            - filename:malware.exe    # Filename in resources
            - task.url:"https://..."  # Exact URL match
            - page.status:404         # HTTP status code
            - page.country:US         # Country code
            - date:>now-7d            # Scans from last 7 days
            
        Logical Operators:
            - AND (default)
            - OR
            - NOT
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> 
            >>> # Search for domain
            >>> result = scanner.search("domain:malicious-site.com")
            >>> 
            >>> # Search for recent scans with specific IP
            >>> result = scanner.search("ip:1.2.3.4 AND date:>now-7d")
            >>> 
            >>> # Search for phishing pages
            >>> result = scanner.search("page.domain:*login* AND page.status:200")
            >>> 
            >>> for scan in result['results'][:5]:
            ...     print(f"{scan['task']['url']} - {scan['task']['time']}")
        """
        try:
            endpoint = f"{self.base_url}/search/"
            
            params = {
                "q": query,
                "size": min(size, 10000)
            }
            
            response = requests.get(
                endpoint,
                headers={"API-Key": self.api_key},
                params=params,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                
                return {
                    "status": "success",
                    "query": query,
                    "total": data.get("total", 0),
                    "has_more": data.get("has_more", False),
                    "results": data.get("results", []),
                    "raw_response": data
                }
            else:
                return {
                    "status": "error",
                    "query": query,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "query": query,
                "message": str(e)
            }
    
    def search_domain(self, domain: str, size: int = 100) -> Dict:
        """
        Search for all scans of a specific domain.
        
        Convenience method to search for all scans containing a specific domain.
        
        Args:
            domain: Domain name (e.g., "example.com")
            size: Number of results to return (default: 100)
            
        Returns:
            Dictionary containing search results
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> result = scanner.search_domain("suspicious-site.com")
            >>> print(f"Found {result['total']} scans")
            >>> if result['total'] > 0:
            ...     latest = result['results'][0]
            ...     print(f"Latest scan: {latest['task']['time']}")
        """
        return self.search(f"domain:{domain}", size=size)
    
    def search_ip(self, ip_address: str, size: int = 100) -> Dict:
        """
        Search for all scans involving a specific IP address.
        
        Convenience method to search for all scans that contacted a specific IP.
        
        Args:
            ip_address: IP address (e.g., "1.2.3.4")
            size: Number of results to return (default: 100)
            
        Returns:
            Dictionary containing search results
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> result = scanner.search_ip("1.2.3.4")
            >>> for scan in result['results']:
            ...     print(f"URL: {scan['page']['url']}")
        """
        return self.search(f"ip:{ip_address}", size=size)
    
    def search_hash(self, file_hash: str, size: int = 100) -> Dict:
        """
        Search for scans containing a specific file hash.
        
        Searches for pages that loaded resources matching the given hash.
        Useful for tracking malware distribution.
        
        Args:
            file_hash: SHA256 hash of a file/resource
            size: Number of results to return (default: 100)
            
        Returns:
            Dictionary containing search results
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> result = scanner.search_hash("abc123...")
            >>> print(f"Hash found in {result['total']} scans")
        """
        return self.search(f"hash:{file_hash}", size=size)
    
    def scan_and_wait(self, url: str, visibility: str = "private",
                      max_wait: int = 60, poll_interval: int = 5) -> Dict:
        """
        Submit a URL for scanning and wait for results.
        
        Convenience method that submits a scan and automatically polls
        for results until they're available or timeout is reached.
        
        Args:
            url: URL to scan
            visibility: Scan visibility (default: "private")
            max_wait: Maximum time to wait in seconds (default: 60)
            poll_interval: Time between result checks in seconds (default: 5)
            
        Returns:
            Dictionary containing scan results (same as get_result())
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> result = scanner.scan_and_wait("https://example.com")
            >>> if result['status'] == 'success':
            ...     print(f"Malicious: {result['malicious']}")
            ...     print(f"Score: {result['score']}")
        """
        # Submit scan
        scan_result = self.scan_url(url, visibility=visibility)
        
        if scan_result["status"] != "success":
            return scan_result
        
        scan_id = scan_result["scan_id"]
        elapsed = 0
        
        # Wait for results
        while elapsed < max_wait:
            time.sleep(poll_interval)
            elapsed += poll_interval
            
            result = self.get_result(scan_id)
            
            if result["status"] == "success":
                return result
            elif result["status"] == "not_found":
                # Still processing, continue waiting
                continue
            else:
                # Error occurred
                return result
        
        # Timeout reached
        return {
            "status": "timeout",
            "scan_id": scan_id,
            "message": f"Scan did not complete within {max_wait} seconds. Try get_result() later."
        }
    
    def get_quota(self) -> Dict:
        """
        Check API usage and quota information.
        
        Returns information about your current API usage and limits.
        
        Returns:
            Dictionary with quota information:
            {
                "status": "success" or "error",
                "limits": dict,
                "usage": dict
            }
            
        Example:
            >>> scanner = URLScanAnalyzer(api_key="your_key")
            >>> quota = scanner.get_quota()
            >>> print(f"Daily submissions used: {quota['usage']['submissions']}")
        """
        try:
            endpoint = f"{self.base_url}/user/quotas/"
            
            response = requests.get(
                endpoint,
                headers={"API-Key": self.api_key},
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                
                return {
                    "status": "success",
                    "limits": data.get("limits", {}),
                    "usage": data.get("usage", {}),
                    "raw_response": data
                }
            else:
                return {
                    "status": "error",
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "message": str(e)
            }
