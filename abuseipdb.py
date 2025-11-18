"""
AbuseIPDB Analyzer Module
==========================

This module provides an interface to the AbuseIPDB API for analyzing
IP addresses and their abuse history.

AbuseIPDB is a project dedicated to helping combat the spread of hackers,
spammers, and abusive activity on the internet.

Classes:
    AbuseIPDBAnalyzer: Main analyzer class for AbuseIPDB operations
"""

import requests
from typing import Dict, List, Optional


class AbuseIPDBAnalyzer:
    """
    AbuseIPDB API v2 Analyzer
    
    This class provides methods to check IP addresses against the AbuseIPDB
    database for abuse reports and confidence scores.
    
    Attributes:
        api_key (str): AbuseIPDB API key
        base_url (str): Base URL for AbuseIPDB API v2
        timeout (int): Request timeout in seconds
        
    Rate Limits (Free Tier):
        - 1,000 requests per day
        - Rate limited to prevent abuse
    """
    
    def __init__(self, api_key: str, timeout: int = 30):
        """
        Initialize AbuseIPDB analyzer.
        
        Args:
            api_key: AbuseIPDB API key
            timeout: Request timeout in seconds (default: 30)
        """
        self.api_key = api_key
        self.base_url = "https://api.abuseipdb.com/api/v2"
        self.timeout = timeout
        self._headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }
    
    def check_ip(self, ip_address: str, max_age_days: int = 90, verbose: bool = True) -> Dict:
        """
        Check an IP address for abuse reports.
        
        Queries AbuseIPDB for abuse reports and confidence score for the
        specified IP address. The confidence score is a percentage indicating
        how confident AbuseIPDB is that the IP is malicious.
        
        Args:
            ip_address: IP address to check (e.g., "8.8.8.8")
            max_age_days: Maximum age of reports to retrieve (default: 90, max: 365)
            verbose: Include detailed report information (default: True)
            
        Returns:
            Dictionary containing abuse information:
            {
                "status": "success" or "error",
                "ip": str,
                "abuse_confidence_score": int (0-100),
                "usage_type": str,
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
                "reports": list (if verbose=True)
            }
            
        Confidence Score Interpretation:
            - 100: Definitely abusive
            - 75-99: Very likely abusive
            - 50-74: Likely abusive
            - 25-49: Possibly abusive
            - 0-24: Probably not abusive
            
        Example:
            >>> abusedb = AbuseIPDBAnalyzer(api_key="your_key")
            >>> result = abusedb.check_ip("1.2.3.4")
            >>> if result['abuse_confidence_score'] > 75:
            ...     print("High confidence of abuse!")
            >>> print(f"Total reports: {result['total_reports']}")
        """
        try:
            endpoint = f"{self.base_url}/check"
            
            params = {
                "ipAddress": ip_address,
                "maxAgeInDays": max_age_days
            }
            
            if verbose:
                params["verbose"] = ""
            
            response = requests.get(
                endpoint,
                headers=self._headers,
                params=params,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                ip_data = data.get("data", {})
                
                result = {
                    "status": "success",
                    "ip": ip_address,
                    "abuse_confidence_score": ip_data.get("abuseConfidenceScore", 0),
                    "usage_type": ip_data.get("usageType", "Unknown"),
                    "isp": ip_data.get("isp", "Unknown"),
                    "domain": ip_data.get("domain", ""),
                    "hostnames": ip_data.get("hostnames", []),
                    "country_code": ip_data.get("countryCode", ""),
                    "country_name": ip_data.get("countryName", "Unknown"),
                    "is_whitelisted": ip_data.get("isWhitelisted", False),
                    "is_tor": ip_data.get("isTor", False),
                    "total_reports": ip_data.get("totalReports", 0),
                    "num_distinct_users": ip_data.get("numDistinctUsers", 0),
                    "last_reported_at": ip_data.get("lastReportedAt", ""),
                    "raw_response": data
                }
                
                if verbose and "reports" in ip_data:
                    result["reports"] = ip_data.get("reports", [])
                
                return result
                
            elif response.status_code == 429:
                return {
                    "status": "error",
                    "ip": ip_address,
                    "message": "Rate limit exceeded. Wait before making more requests."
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
    
    def check_block(self, network: str, max_age_days: int = 90) -> Dict:
        """
        Check a network block (CIDR) for abuse reports.
        
        Queries AbuseIPDB for all reported IPs within a network block.
        Useful for checking entire subnets.
        
        Note: This endpoint requires a premium API key.
        
        Args:
            network: Network in CIDR notation (e.g., "192.168.1.0/24")
            max_age_days: Maximum age of reports (default: 90, max: 365)
            
        Returns:
            Dictionary containing block abuse information:
            {
                "status": "success" or "error",
                "network": str,
                "network_address": str,
                "netmask": str,
                "min_address": str,
                "max_address": str,
                "num_possible_hosts": int,
                "address_space_desc": str,
                "reported_addresses": list
            }
            
        Example:
            >>> abusedb = AbuseIPDBAnalyzer(api_key="your_premium_key")
            >>> result = abusedb.check_block("192.168.1.0/24")
            >>> print(f"Reported IPs: {len(result['reported_addresses'])}")
        """
        try:
            endpoint = f"{self.base_url}/check-block"
            
            params = {
                "network": network,
                "maxAgeInDays": max_age_days
            }
            
            response = requests.get(
                endpoint,
                headers=self._headers,
                params=params,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                block_data = data.get("data", {})
                
                return {
                    "status": "success",
                    "network": network,
                    "network_address": block_data.get("networkAddress", ""),
                    "netmask": block_data.get("netmask", ""),
                    "min_address": block_data.get("minAddress", ""),
                    "max_address": block_data.get("maxAddress", ""),
                    "num_possible_hosts": block_data.get("numPossibleHosts", 0),
                    "address_space_desc": block_data.get("addressSpaceDesc", ""),
                    "reported_addresses": block_data.get("reportedAddress", []),
                    "raw_response": data
                }
            elif response.status_code == 402:
                return {
                    "status": "error",
                    "network": network,
                    "message": "This endpoint requires a premium API key"
                }
            else:
                return {
                    "status": "error",
                    "network": network,
                    "code": response.status_code,
                    "message": response.text
                }
                
        except Exception as e:
            return {
                "status": "error",
                "network": network,
                "message": str(e)
            }
    
    def get_blacklist(self, confidence_minimum: int = 90, limit: int = 10000) -> Dict:
        """
        Retrieve the AbuseIPDB blacklist.
        
        Returns a list of the most reported IP addresses with a confidence
        score above the specified minimum.
        
        Note: This endpoint requires authentication but is available to free users.
        
        Args:
            confidence_minimum: Minimum confidence score (0-100, default: 90)
            limit: Maximum number of IPs to return (max: 10000, default: 10000)
            
        Returns:
            Dictionary containing blacklist data:
            {
                "status": "success" or "error",
                "generated_at": str,
                "count": int,
                "blacklist": list of dicts
            }
            
        Example:
            >>> abusedb = AbuseIPDBAnalyzer(api_key="your_key")
            >>> result = abusedb.get_blacklist(confidence_minimum=95, limit=100)
            >>> print(f"Blacklisted IPs: {result['count']}")
            >>> for ip_info in result['blacklist'][:5]:
            ...     print(f"{ip_info['ipAddress']}: {ip_info['abuseConfidenceScore']}%")
        """
        try:
            endpoint = f"{self.base_url}/blacklist"
            
            params = {
                "confidenceMinimum": confidence_minimum,
                "limit": limit
            }
            
            response = requests.get(
                endpoint,
                headers=self._headers,
                params=params,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                data = response.json()
                meta = data.get("meta", {})
                
                return {
                    "status": "success",
                    "generated_at": meta.get("generatedAt", ""),
                    "count": len(data.get("data", [])),
                    "blacklist": data.get("data", []),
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
    
    def report_ip(self, ip_address: str, categories: List[int], comment: str = "") -> Dict:
        """
        Report an IP address for abusive activity.
        
        Submit a report about an IP address engaged in abusive activity.
        This helps the community by sharing threat intelligence.
        
        Args:
            ip_address: IP address to report
            categories: List of abuse category IDs (see category mapping below)
            comment: Optional comment describing the abuse (max 1024 chars)
            
        Category IDs:
            3: Fraud Orders
            4: DDoS Attack
            5: FTP Brute-Force
            6: Ping of Death
            7: Phishing
            8: Fraud VoIP
            9: Open Proxy
            10: Web Spam
            11: Email Spam
            12: Blog Spam
            13: VPN IP
            14: Port Scan
            15: Hacking
            16: SQL Injection
            17: Spoofing
            18: Brute-Force
            19: Bad Web Bot
            20: Exploited Host
            21: Web App Attack
            22: SSH
            23: IoT Targeted
            
        Returns:
            Dictionary with report submission status:
            {
                "status": "success" or "error",
                "ip": str,
                "abuse_confidence_score": int,
                "message": str
            }
            
        Example:
            >>> abusedb = AbuseIPDBAnalyzer(api_key="your_key")
            >>> result = abusedb.report_ip(
            ...     ip_address="1.2.3.4",
            ...     categories=[14, 18],  # Port Scan + Brute-Force
            ...     comment="Multiple SSH brute-force attempts"
            ... )
            >>> print(f"Report submitted: {result['message']}")
        """
        try:
            endpoint = f"{self.base_url}/report"
            
            data = {
                "ip": ip_address,
                "categories": ",".join(map(str, categories))
            }
            
            if comment:
                data["comment"] = comment[:1024]  # Enforce max length
            
            response = requests.post(
                endpoint,
                headers=self._headers,
                data=data,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                result = response.json()
                report_data = result.get("data", {})
                
                return {
                    "status": "success",
                    "ip": ip_address,
                    "abuse_confidence_score": report_data.get("abuseConfidenceScore", 0),
                    "message": "Report submitted successfully",
                    "raw_response": result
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
    
    @staticmethod
    def get_category_name(category_id: int) -> str:
        """
        Get the human-readable name for a category ID.
        
        Args:
            category_id: Abuse category ID
            
        Returns:
            Category name as string
            
        Example:
            >>> name = AbuseIPDBAnalyzer.get_category_name(14)
            >>> print(name)  # "Port Scan"
        """
        categories = {
            3: "Fraud Orders",
            4: "DDoS Attack",
            5: "FTP Brute-Force",
            6: "Ping of Death",
            7: "Phishing",
            8: "Fraud VoIP",
            9: "Open Proxy",
            10: "Web Spam",
            11: "Email Spam",
            12: "Blog Spam",
            13: "VPN IP",
            14: "Port Scan",
            15: "Hacking",
            16: "SQL Injection",
            17: "Spoofing",
            18: "Brute-Force",
            19: "Bad Web Bot",
            20: "Exploited Host",
            21: "Web App Attack",
            22: "SSH",
            23: "IoT Targeted"
        }
        return categories.get(category_id, "Unknown Category")
