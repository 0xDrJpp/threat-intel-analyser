"""
Report Generator Module
=======================

This module handles generating human-readable reports from threat
intelligence analysis results.

Classes:
    ReportGenerator: Generates formatted reports in various formats
"""

import json
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path


class ReportGenerator:
    """
    Report Generator
    
    Generates formatted reports from threat intelligence analysis results.
    Supports multiple output formats:
    - Console (human-readable text)
    - JSON (machine-readable)
    - Markdown (documentation-friendly)
    - CSV (spreadsheet-compatible)
    
    Attributes:
        results (List[Dict]): List of analysis results
    """
    
    def __init__(self, results: Optional[List[Dict]] = None):
        """
        Initialize report generator.
        
        Args:
            results: Optional list of analysis results
            
        Example:
            >>> results = [vt_result, abuse_result, urlscan_result]
            >>> reporter = ReportGenerator(results)
            >>> reporter.print_console_report()
        """
        self.results = results or []
    
    def add_result(self, result: Dict) -> None:
        """
        Add an analysis result to the report.
        
        Args:
            result: Analysis result dictionary
            
        Example:
            >>> reporter = ReportGenerator()
            >>> reporter.add_result(vt_result)
            >>> reporter.add_result(abuse_result)
        """
        self.results.append(result)
    
    def clear_results(self) -> None:
        """Clear all stored results."""
        self.results = []
    
    def calculate_threat_score(self, result: Dict) -> int:
        """
        Calculate a threat score (0-100) based on analysis results.
        
        Args:
            result: Analysis result dictionary
            
        Returns:
            Threat score from 0 (safe) to 100 (malicious)
            
        Example:
            >>> score = reporter.calculate_threat_score(result)
            >>> if score > 75:
            ...     print("High threat!")
        """
        score = 0
        
        # VirusTotal scoring
        if "virustotal" in result:
            vt = result["virustotal"]
            if vt.get("status") == "success":
                malicious = vt.get("stats", {}).get("malicious", 0)
                suspicious = vt.get("stats", {}).get("suspicious", 0)
                total = sum(vt.get("stats", {}).values())
                
                if total > 0:
                    detection_rate = (malicious + suspicious * 0.5) / total
                    score += detection_rate * 40  # Max 40 points from VT
        
        # AbuseIPDB scoring
        if "abuseipdb" in result:
            abuse = result["abuseipdb"]
            if abuse.get("status") == "success":
                confidence = abuse.get("abuse_confidence_score", 0)
                score += (confidence / 100) * 30  # Max 30 points from AbuseIPDB
        
        # URLScan.io scoring
        if "urlscan" in result:
            urlscan = result["urlscan"]
            if urlscan.get("status") == "success":
                if urlscan.get("malicious"):
                    score += 30  # Max 30 points from URLScan
                else:
                    urlscan_score = urlscan.get("score", 0)
                    score += (urlscan_score / 100) * 30
        
        return min(int(score), 100)
    
    def get_threat_level(self, score: int) -> str:
        """
        Convert threat score to human-readable level.
        
        Args:
            score: Threat score (0-100)
            
        Returns:
            Threat level string with emoji
            
        Example:
            >>> level = reporter.get_threat_level(85)
            >>> print(level)  # "🔴 CRITICAL"
        """
        if score >= 80:
            return "🔴 CRITICAL"
        elif score >= 60:
            return "🟠 HIGH"
        elif score >= 40:
            return "🟡 MEDIUM"
        elif score >= 20:
            return "🟢 LOW"
        else:
            return "⚪ MINIMAL"
    
    def print_console_report(self, detailed: bool = False) -> None:
        """
        Print formatted report to console.
        
        Args:
            detailed: Include detailed information (default: False)
            
        Example:
            >>> reporter = ReportGenerator(results)
            >>> reporter.print_console_report(detailed=True)
        """
        print("\n" + "="*80)
        print("THREAT INTELLIGENCE ANALYSIS REPORT")
        print("="*80)
        print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Total Indicators Analyzed: {len(self.results)}")
        print("="*80)
        
        for idx, result in enumerate(self.results, 1):
            self._print_result(result, idx, detailed)
    
    def _print_result(self, result: Dict, index: int, detailed: bool) -> None:
        """Print a single result to console."""
        print(f"\n[{index}] Indicator Analysis")
        print("-" * 80)
        
        # Calculate overall threat
        threat_score = self.calculate_threat_score(result)
        threat_level = self.get_threat_level(threat_score)
        
        print(f"Threat Level: {threat_level} (Score: {threat_score}/100)")
        print()
        
        # VirusTotal results
        if "virustotal" in result:
            self._print_virustotal_result(result["virustotal"], detailed)
        
        # AbuseIPDB results
        if "abuseipdb" in result:
            self._print_abuseipdb_result(result["abuseipdb"], detailed)
        
        # URLScan results
        if "urlscan" in result:
            self._print_urlscan_result(result["urlscan"], detailed)
        
        print("-" * 80)
    
    def _print_virustotal_result(self, vt: Dict, detailed: bool) -> None:
        """Print VirusTotal results."""
        print("📊 VirusTotal Analysis:")
        
        if vt.get("status") == "success":
            stats = vt.get("stats", {})
            indicator_type = vt.get("ip") or vt.get("domain") or vt.get("url") or vt.get("hash")
            
            print(f"   Indicator: {indicator_type}")
            print(f"   Malicious: {stats.get('malicious', 0)}")
            print(f"   Suspicious: {stats.get('suspicious', 0)}")
            print(f"   Harmless: {stats.get('harmless', 0)}")
            print(f"   Undetected: {stats.get('undetected', 0)}")
            
            if "reputation" in vt:
                print(f"   Reputation: {vt.get('reputation', 0)}")
            
            if detailed and "country" in vt:
                print(f"   Country: {vt.get('country', 'Unknown')}")
                if "asn" in vt:
                    print(f"   ASN: {vt.get('asn', 0)}")
                if "owner" in vt:
                    print(f"   Owner: {vt.get('owner', 'Unknown')}")
        else:
            print(f"   Status: {vt.get('status')} - {vt.get('message', 'Unknown error')}")
        
        print()
    
    def _print_abuseipdb_result(self, abuse: Dict, detailed: bool) -> None:
        """Print AbuseIPDB results."""
        print("🛡️  AbuseIPDB Analysis:")
        
        if abuse.get("status") == "success":
            print(f"   IP: {abuse.get('ip', 'Unknown')}")
            print(f"   Abuse Confidence: {abuse.get('abuse_confidence_score', 0)}%")
            print(f"   Total Reports: {abuse.get('total_reports', 0)}")
            print(f"   Country: {abuse.get('country_code', 'Unknown')}")
            print(f"   Is Whitelisted: {'Yes' if abuse.get('is_whitelisted') else 'No'}")
            print(f"   Is Tor: {'Yes' if abuse.get('is_tor') else 'No'}")
            
            if detailed:
                print(f"   ISP: {abuse.get('isp', 'Unknown')}")
                print(f"   Usage Type: {abuse.get('usage_type', 'Unknown')}")
                print(f"   Distinct Reporters: {abuse.get('num_distinct_users', 0)}")
        else:
            print(f"   Status: {abuse.get('status')} - {abuse.get('message', 'Unknown error')}")
        
        print()
    
    def _print_urlscan_result(self, urlscan: Dict, detailed: bool) -> None:
        """Print URLScan.io results."""
        print("🔍 URLScan.io Analysis:")
        
        if urlscan.get("status") == "success":
            print(f"   URL: {urlscan.get('url', 'Unknown')}")
            print(f"   Malicious: {'Yes' if urlscan.get('malicious') else 'No'}")
            print(f"   Score: {urlscan.get('score', 0)}/100")
            
            if urlscan.get('domain'):
                print(f"   Domain: {urlscan.get('domain', 'Unknown')}")
            if urlscan.get('ip'):
                print(f"   IP: {urlscan.get('ip', 'Unknown')}")
            if urlscan.get('country'):
                print(f"   Country: {urlscan.get('country', 'Unknown')}")
            
            if detailed:
                if urlscan.get('server'):
                    print(f"   Server: {urlscan.get('server', 'Unknown')}")
                if urlscan.get('categories'):
                    print(f"   Categories: {', '.join(urlscan.get('categories', []))}")
                if urlscan.get('screenshot'):
                    print(f"   Screenshot: {urlscan.get('screenshot', '')}")
        else:
            print(f"   Status: {urlscan.get('status')} - {urlscan.get('message', 'Unknown error')}")
        
        print()
    
    def generate_json_report(self, output_file: Optional[str] = None) -> str:
        """
        Generate JSON report.
        
        Args:
            output_file: Optional path to save report
            
        Returns:
            JSON string of the report
            
        Example:
            >>> reporter = ReportGenerator(results)
            >>> json_report = reporter.generate_json_report("report.json")
        """
        report = {
            "generated_at": datetime.now().isoformat(),
            "total_indicators": len(self.results),
            "results": []
        }
        
        for result in self.results:
            threat_score = self.calculate_threat_score(result)
            
            report["results"].append({
                "threat_score": threat_score,
                "threat_level": self.get_threat_level(threat_score),
                "data": result
            })
        
        json_str = json.dumps(report, indent=2)
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(json_str)
            print(f"JSON report saved to: {output_file}")
        
        return json_str
    
    def generate_markdown_report(self, output_file: Optional[str] = None) -> str:
        """
        Generate comprehensive Markdown report.
        
        Args:
            output_file: Optional path to save report
            
        Returns:
            Markdown string of the report
            
        Example:
            >>> reporter = ReportGenerator(results)
            >>> md_report = reporter.generate_markdown_report("report.md")
        """
        from datetime import datetime
        
        # Get summary statistics
        stats = self.generate_summary_stats()
        
        md_lines = [
            "# 🔒 Threat Intelligence Analysis Report",
            "",
            f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
            f"**Total Indicators Analyzed:** {len(self.results)}  ",
            f"**Average Threat Score:** {stats['average_threat_score']:.1f}/100  ",
            "",
            "---",
            "",
            "## 📊 Executive Summary",
            "",
            "### Threat Distribution",
            "",
            "| Risk Level | Count | Percentage |",
            "|------------|-------|------------|"
        ]
        
        # Add threat distribution table
        total = stats['total_indicators']
        for level, count in stats['threat_distribution'].items():
            if total > 0:
                percentage = (count / total) * 100
                emoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢',
                    'minimal': '⚪'
                }.get(level, '⚫')
                md_lines.append(f"| {emoji} {level.capitalize()} | {count} | {percentage:.1f}% |")
        
        md_lines.extend([
            "",
            "### Services Used",
            ""
        ])
        
        for service in stats['services_used']:
            service_name = {
                'virustotal': '✓ VirusTotal',
                'abuseipdb': '✓ AbuseIPDB',
                'urlscan': '✓ URLScan.io'
            }.get(service, service)
            md_lines.append(f"- {service_name}")
        
        md_lines.extend([
            "",
            "---",
            "",
            "## 🎯 Detailed Analysis",
            ""
        ])
        
        # Sort results by threat score (highest first)
        sorted_results = sorted(
            enumerate(self.results, 1),
            key=lambda x: self.calculate_threat_score(x[1]),
            reverse=True
        )
        
        for idx, result in sorted_results:
            threat_score = self.calculate_threat_score(result)
            threat_level = self.get_threat_level(threat_score)
            
            # Get indicator info
            indicator_type = result.get('type', 'unknown')
            indicator_value = result.get('value', 'unknown')
            
            md_lines.extend([
                f"### [{idx}] {indicator_type.upper()}: `{indicator_value}`",
                "",
                f"**Threat Assessment:** {threat_level} ({threat_score}/100)",
                ""
            ])
            
            # Add analysis sections for each service
            if "virustotal" in result:
                md_lines.extend(self._format_virustotal_markdown(result["virustotal"], detailed=True))
            
            if "abuseipdb" in result:
                md_lines.extend(self._format_abuseipdb_markdown(result["abuseipdb"], detailed=True))
            
            if "urlscan" in result:
                md_lines.extend(self._format_urlscan_markdown(result["urlscan"], detailed=True))
            
            md_lines.extend(["---", ""])
        
        # Add recommendations section
        md_lines.extend([
            "## 💡 Recommendations",
            "",
            self._generate_recommendations(stats),
            "",
            "---",
            "",
            "## 📝 Report Metadata",
            "",
            f"- **Report Generated:** {datetime.now().isoformat()}",
            f"- **Total Indicators:** {stats['total_indicators']}",
            f"- **Analysis Services:** {', '.join(stats['services_used'])}",
            f"- **Tool:** Threat Intelligence Toolkit v1.0.0",
            ""
        ])
        
        markdown = "\n".join(md_lines)
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(markdown)
        
        return markdown
    
    def _format_virustotal_markdown(self, vt: Dict, detailed: bool = False) -> List[str]:
        """Format VirusTotal results as Markdown."""
        lines = ["#### 📊 VirusTotal Analysis", ""]
        
        if vt.get("status") == "success":
            stats = vt.get("stats", {})
            total_vendors = sum(stats.values())
            
            lines.extend([
                "| Metric | Value |",
                "|--------|-------|",
                f"| **Malicious Detections** | {stats.get('malicious', 0)} / {total_vendors} |",
                f"| **Suspicious Detections** | {stats.get('suspicious', 0)} |",
                f"| **Harmless** | {stats.get('harmless', 0)} |",
                f"| **Undetected** | {stats.get('undetected', 0)} |"
            ])
            
            if "reputation" in vt:
                lines.append(f"| **Reputation Score** | {vt.get('reputation', 0)} |")
            
            if detailed:
                if "country" in vt:
                    lines.append(f"| **Country** | {vt.get('country', 'Unknown')} |")
                if "asn" in vt:
                    lines.append(f"| **ASN** | {vt.get('asn', 'N/A')} |")
                if "owner" in vt:
                    lines.append(f"| **Owner** | {vt.get('owner', 'Unknown')} |")
            
            lines.append("")
            
            # Add detection ratio visualization
            if total_vendors > 0:
                detection_rate = (stats.get('malicious', 0) / total_vendors) * 100
                lines.extend([
                    f"**Detection Rate:** {detection_rate:.1f}%",
                    ""
                ])
        else:
            lines.extend([
                f"❌ **Status:** {vt.get('status')}",
                f"**Message:** {vt.get('message', 'Unknown error')}",
                ""
            ])
        
        return lines
    
    def _format_abuseipdb_markdown(self, abuse: Dict, detailed: bool = False) -> List[str]:
        """Format AbuseIPDB results as Markdown."""
        lines = ["#### 🛡️ AbuseIPDB Analysis", ""]
        
        if abuse.get("status") == "success":
            confidence = abuse.get('abuse_confidence_score', 0)
            
            lines.extend([
                "| Metric | Value |",
                "|--------|-------|",
                f"| **Abuse Confidence Score** | {confidence}% |",
                f"| **Total Reports** | {abuse.get('total_reports', 0)} |",
                f"| **Country** | {abuse.get('country_code', 'Unknown')} |",
                f"| **Whitelisted** | {'✓ Yes' if abuse.get('is_whitelisted') else '✗ No'} |",
                f"| **Tor Exit Node** | {'✓ Yes' if abuse.get('is_tor') else '✗ No'} |"
            ])
            
            if detailed:
                lines.extend([
                    f"| **ISP** | {abuse.get('isp', 'Unknown')} |",
                    f"| **Usage Type** | {abuse.get('usage_type', 'Unknown')} |",
                    f"| **Distinct Reporters** | {abuse.get('num_distinct_users', 0)} |"
                ])
            
            lines.append("")
            
            # Add confidence interpretation
            if confidence >= 75:
                lines.append("⚠️ **Assessment:** Very high confidence of malicious activity")
            elif confidence >= 50:
                lines.append("⚠️ **Assessment:** High confidence of malicious activity")
            elif confidence >= 25:
                lines.append("⚠️ **Assessment:** Moderate confidence of malicious activity")
            else:
                lines.append("✓ **Assessment:** Low confidence of malicious activity")
            
            lines.append("")
        else:
            lines.extend([
                f"❌ **Status:** {abuse.get('status')}",
                f"**Message:** {abuse.get('message', 'Unknown error')}",
                ""
            ])
        
        return lines
    
    def _format_urlscan_markdown(self, urlscan: Dict, detailed: bool = False) -> List[str]:
        """Format URLScan.io results as Markdown."""
        lines = ["#### 🔍 URLScan.io Analysis", ""]
        
        if urlscan.get("status") == "success":
            if urlscan.get("scan_id"):
                # New scan submission
                lines.extend([
                    f"✓ **Scan Submitted Successfully**",
                    "",
                    f"- **Scan ID:** `{urlscan.get('scan_id', 'N/A')}`",
                    f"- **Result URL:** {urlscan.get('result_url', 'N/A')}",
                    f"- **Status:** {urlscan.get('message', 'Processing')}",
                    ""
                ])
            elif "malicious" in urlscan:
                # Scan results
                lines.extend([
                    "| Metric | Value |",
                    "|--------|-------|",
                    f"| **Malicious** | {'🔴 Yes' if urlscan.get('malicious') else '🟢 No'} |",
                    f"| **Score** | {urlscan.get('score', 0)}/100 |"
                ])
                
                if urlscan.get('domain'):
                    lines.append(f"| **Domain** | {urlscan.get('domain', 'Unknown')} |")
                if urlscan.get('ip'):
                    lines.append(f"| **IP Address** | {urlscan.get('ip', 'Unknown')} |")
                if urlscan.get('country'):
                    lines.append(f"| **Country** | {urlscan.get('country', 'Unknown')} |")
                
                if detailed and urlscan.get('server'):
                    lines.append(f"| **Server** | {urlscan.get('server', 'Unknown')} |")
                
                lines.append("")
                
                if urlscan.get('categories'):
                    lines.extend([
                        "**Categories:**",
                        ""
                    ])
                    for cat in urlscan.get('categories', []):
                        lines.append(f"- {cat}")
                    lines.append("")
                
                if urlscan.get('screenshot'):
                    lines.extend([
                        f"**Screenshot:** [View]({urlscan.get('screenshot')})",
                        ""
                    ])
            elif "total_scans" in urlscan:
                # Search results
                lines.extend([
                    f"**Total Scans Found:** {urlscan.get('total_scans', 0)}",
                    ""
                ])
                if urlscan.get('total_scans', 0) > 0 and 'latest_scan' in urlscan:
                    latest = urlscan['latest_scan']
                    lines.extend([
                        "**Latest Scan:**",
                        f"- Malicious: {'🔴 Yes' if latest.get('malicious') else '🟢 No'}",
                        f"- URL: {latest.get('url', 'N/A')}",
                        ""
                    ])
        else:
            lines.extend([
                f"❌ **Status:** {urlscan.get('status')}",
                f"**Message:** {urlscan.get('message', 'Unknown error')}",
                ""
            ])
        
        return lines
    
    def _generate_recommendations(self, stats: Dict) -> str:
        """Generate recommendations based on analysis results."""
        recommendations = []
        
        threat_dist = stats['threat_distribution']
        total = stats['total_indicators']
        
        if threat_dist['critical'] > 0:
            recommendations.append(
                f"🔴 **CRITICAL:** {threat_dist['critical']} indicator(s) identified as critical threats. "
                "Immediate action recommended:\n"
                "   - Block these indicators at firewall/network level\n"
                "   - Review logs for any related activity\n"
                "   - Initiate incident response procedures if activity detected"
            )
        
        if threat_dist['high'] > 0:
            recommendations.append(
                f"🟠 **HIGH:** {threat_dist['high']} indicator(s) flagged as high risk. "
                "Recommended actions:\n"
                "   - Add to monitoring/watchlist\n"
                "   - Review for false positives\n"
                "   - Consider blocking if activity is detected"
            )
        
        if threat_dist['medium'] > 0:
            recommendations.append(
                f"🟡 **MEDIUM:** {threat_dist['medium']} indicator(s) with moderate risk. "
                "Monitor for suspicious activity."
            )
        
        if threat_dist['low'] > 0 or threat_dist['minimal'] > 0:
            low_count = threat_dist['low'] + threat_dist['minimal']
            recommendations.append(
                f"🟢 **LOW/MINIMAL:** {low_count} indicator(s) appear to be low risk. "
                "Continue standard monitoring procedures."
            )
        
        if total > 0:
            critical_percentage = (threat_dist['critical'] / total) * 100
            if critical_percentage > 50:
                recommendations.append(
                    "\n⚠️ **HIGH ALERT:** More than 50% of analyzed indicators are critical threats. "
                    "This suggests a potential ongoing attack or compromise. Recommend escalation to security team."
                )
        
        if not recommendations:
            recommendations.append("✓ All analyzed indicators appear to be clean. Continue regular monitoring.")
        
        return "\n\n".join(recommendations)
    
    def generate_summary_stats(self) -> Dict:
        """
        Generate summary statistics for all analyzed indicators.
        
        Returns:
            Dictionary with summary statistics
            
        Example:
            >>> reporter = ReportGenerator(results)
            >>> stats = reporter.generate_summary_stats()
            >>> print(f"Critical threats: {stats['threat_distribution']['critical']}")
        """
        stats = {
            "total_indicators": len(self.results),
            "threat_distribution": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "minimal": 0
            },
            "average_threat_score": 0,
            "services_used": set()
        }
        
        total_score = 0
        
        for result in self.results:
            # Calculate threat level distribution
            threat_score = self.calculate_threat_score(result)
            total_score += threat_score
            
            if threat_score >= 80:
                stats["threat_distribution"]["critical"] += 1
            elif threat_score >= 60:
                stats["threat_distribution"]["high"] += 1
            elif threat_score >= 40:
                stats["threat_distribution"]["medium"] += 1
            elif threat_score >= 20:
                stats["threat_distribution"]["low"] += 1
            else:
                stats["threat_distribution"]["minimal"] += 1
            
            # Track services used
            if "virustotal" in result:
                stats["services_used"].add("virustotal")
            if "abuseipdb" in result:
                stats["services_used"].add("abuseipdb")
            if "urlscan" in result:
                stats["services_used"].add("urlscan")
        
        if self.results:
            stats["average_threat_score"] = total_score / len(self.results)
        
        stats["services_used"] = list(stats["services_used"])
        
        return stats
