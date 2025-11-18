#!/usr/bin/env python3
"""
Threat Intelligence Toolkit - Main CLI Application
===================================================

A comprehensive threat intelligence analysis tool for security researchers.

Usage:
    python -m threat_intel_toolkit [options]
    
For help:
    python -m threat_intel_toolkit --help
"""

import argparse
import sys
import time
from pathlib import Path
from typing import List, Dict

from .analyzers import VirusTotalAnalyzer, AbuseIPDBAnalyzer, URLScanAnalyzer
from .utils import ConfigManager, ReportGenerator


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Toolkit - Analyze IPs, domains, URLs, and file hashes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Setup configuration
  python -m threat_intel_toolkit --setup
  
  # Analyze single indicators
  python -m threat_intel_toolkit --ip 1.2.3.4
  python -m threat_intel_toolkit --domain malicious-site.com
  python -m threat_intel_toolkit --url https://suspicious-site.com
  python -m threat_intel_toolkit --hash 44d88612fea8a8f36de82e1278abb02f
  
  # Batch analysis from file
  python -m threat_intel_toolkit --file iocs.txt --output report.json
  
  # Specify output format
  python -m threat_intel_toolkit --ip 1.2.3.4 --output report.md --format markdown
        """
    )
    
    # Configuration
    parser.add_argument("--setup", action="store_true",
                       help="Create sample configuration file")
    parser.add_argument("--config", type=str,
                       help="Path to configuration file")
    parser.add_argument("--check-config", action="store_true",
                       help="Check configuration status")
    
    # API Keys (override config)
    parser.add_argument("--vt-key", type=str, help="VirusTotal API key")
    parser.add_argument("--abuse-key", type=str, help="AbuseIPDB API key")
    parser.add_argument("--urlscan-key", type=str, help="URLScan.io API key")
    
    # Single indicator analysis
    parser.add_argument("--ip", type=str, help="Analyze an IP address")
    parser.add_argument("--domain", type=str, help="Analyze a domain")
    parser.add_argument("--url", type=str, help="Analyze a URL")
    parser.add_argument("--hash", type=str, help="Analyze a file hash (MD5, SHA1, SHA256)")
    parser.add_argument("--file-path", type=str, help="Upload a file to VirusTotal")
    
    # Batch analysis
    parser.add_argument("--file", type=str,
                       help="File with IoCs (format: type,value per line)")
    
    # Output options
    parser.add_argument("--output", type=str, help="Output file path")
    parser.add_argument("--format", type=str, choices=["console", "json", "markdown"],
                       default="console", help="Output format (default: console)")
    parser.add_argument("--detailed", action="store_true",
                       help="Include detailed information in report")
    
    # Service selection
    parser.add_argument("--services", type=str,
                       help="Comma-separated list of services to use (vt,abuse,urlscan)")
    
    return parser.parse_args()


def detect_ioc_type(value: str) -> str:
    """
    Automatically detect the type of an IoC.
    
    Args:
        value: The IoC value to analyze
        
    Returns:
        One of: 'ip', 'domain', 'url', 'hash', or 'unknown'
    """
    import re
    
    value = value.strip()
    
    # URL detection (must come first)
    if value.startswith(('http://', 'https://', 'ftp://')):
        return 'url'
    
    # IP address detection (IPv4)
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, value):
        # Validate IP octets are 0-255
        octets = value.split('.')
        if all(0 <= int(octet) <= 255 for octet in octets):
            return 'ip'
    
    # Hash detection (MD5: 32, SHA-1: 40, SHA-256: 64 hex chars)
    if re.match(r'^[a-fA-F0-9]{32}$', value):
        return 'hash'  # MD5
    if re.match(r'^[a-fA-F0-9]{40}$', value):
        return 'hash'  # SHA-1
    if re.match(r'^[a-fA-F0-9]{64}$', value):
        return 'hash'  # SHA-256
    
    # Domain detection (basic pattern)
    domain_pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    if re.match(domain_pattern, value):
        return 'domain'
    
    return 'unknown'


def load_indicators_from_file(file_path: str) -> List[Dict]:
    """
    Load indicators from file with automatic type detection.
    
    Supports two file formats:
    
    Format 1 (explicit type):
        type,value
        ip,1.2.3.4
        domain,example.com
        url,https://example.com
        hash,44d88612fea8a8f36de82e1278abb02f
    
    Format 2 (auto-detect - one IoC per line):
        1.2.3.4
        example.com
        https://example.com
        44d88612fea8a8f36de82e1278abb02f
    
    Args:
        file_path: Path to the file containing IoCs
        
    Returns:
        List of dictionaries with 'type' and 'value' keys
    """
    indicators = []
    
    try:
        with open(file_path, 'r') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                
                # Skip comments and empty lines
                if not line or line.startswith('#'):
                    continue
                
                # Check if line has explicit type (format: type,value)
                if ',' in line:
                    parts = line.split(',', 1)
                    if len(parts) == 2:
                        ioc_type = parts[0].strip().lower()
                        value = parts[1].strip()
                        
                        # Validate explicit type
                        if ioc_type in ['ip', 'domain', 'url', 'hash']:
                            indicators.append({
                                "type": ioc_type,
                                "value": value
                            })
                            continue
                        else:
                            print(f"Warning: Unknown type '{ioc_type}' on line {line_num}, attempting auto-detection")
                            value = line  # Try to auto-detect the whole line
                else:
                    value = line
                
                # Auto-detect IoC type
                detected_type = detect_ioc_type(value)
                
                if detected_type != 'unknown':
                    indicators.append({
                        "type": detected_type,
                        "value": value
                    })
                    print(f"Line {line_num}: Auto-detected as {detected_type}: {value}")
                else:
                    print(f"Warning: Could not identify IoC type on line {line_num}: {line}")
        
        return indicators
        
    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)


def analyze_indicator(indicator_type: str, value: str, analyzers: Dict, services: List[str]) -> Dict:
    """Analyze a single indicator."""
    result = {
        "type": indicator_type,
        "value": value
    }
    
    # VirusTotal analysis
    if 'vt' in services and analyzers.get('vt'):
        if indicator_type == 'ip':
            result['virustotal'] = analyzers['vt'].analyze_ip(value)
        elif indicator_type == 'domain':
            result['virustotal'] = analyzers['vt'].analyze_domain(value)
        elif indicator_type == 'url':
            result['virustotal'] = analyzers['vt'].analyze_url(value)
        elif indicator_type == 'hash':
            result['virustotal'] = analyzers['vt'].analyze_hash(value)
    
    # AbuseIPDB analysis (IP only)
    if 'abuse' in services and analyzers.get('abuse') and indicator_type == 'ip':
        result['abuseipdb'] = analyzers['abuse'].check_ip(value)
    
    # URLScan.io analysis (domain and URL)
    if 'urlscan' in services and analyzers.get('urlscan'):
        if indicator_type == 'domain':
            result['urlscan'] = analyzers['urlscan'].search_domain(value, size=1)
        elif indicator_type == 'url':
            result['urlscan'] = analyzers['urlscan'].scan_url(value)
    
    return result


def main():
    """Main application entry point."""
    args = parse_arguments()
    
    # Handle setup
    if args.setup:
        config = ConfigManager(Path(args.config) if args.config else None)
        config.create_sample_config()
        return
    
    # Check configuration status
    if args.check_config:
        config = ConfigManager(Path(args.config) if args.config else None)
        config.print_config_status()
        return
    
    # Load configuration
    config = ConfigManager(Path(args.config) if args.config else None)
    
    # Override with command-line API keys if provided
    api_keys = {
        'vt': args.vt_key or config.get_api_key('virustotal'),
        'abuse': args.abuse_key or config.get_api_key('abuseipdb'),
        'urlscan': args.urlscan_key or config.get_api_key('urlscan')
    }
    
    # Determine which services to use
    if args.services:
        requested_services = [s.strip() for s in args.services.split(',')]
    else:
        requested_services = ['vt', 'abuse', 'urlscan']
    
    # Initialize analyzers
    analyzers = {}
    
    if 'vt' in requested_services and api_keys['vt']:
        analyzers['vt'] = VirusTotalAnalyzer(api_keys['vt'])
    
    if 'abuse' in requested_services and api_keys['abuse']:
        analyzers['abuse'] = AbuseIPDBAnalyzer(api_keys['abuse'])
    
    if 'urlscan' in requested_services and api_keys['urlscan']:
        analyzers['urlscan'] = URLScanAnalyzer(api_keys['urlscan'])
    
    # Check if we have at least one analyzer
    if not analyzers:
        print("Error: No API keys configured. Run --setup to create configuration.")
        sys.exit(1)
    
    # Collect results
    results = []
    
    # Single indicator analysis
    if args.ip:
        print(f"\nAnalyzing IP: {args.ip}")
        result = analyze_indicator('ip', args.ip, analyzers, requested_services)
        results.append(result)
    
    if args.domain:
        print(f"\nAnalyzing Domain: {args.domain}")
        result = analyze_indicator('domain', args.domain, analyzers, requested_services)
        results.append(result)
    
    if args.url:
        print(f"\nAnalyzing URL: {args.url}")
        result = analyze_indicator('url', args.url, analyzers, requested_services)
        results.append(result)
    
    if args.hash:
        print(f"\nAnalyzing Hash: {args.hash}")
        result = analyze_indicator('hash', args.hash, analyzers, requested_services)
        results.append(result)
    
    if args.file_path:
        if analyzers.get('vt'):
            print(f"\nUploading file: {args.file_path}")
            upload_result = analyzers['vt'].upload_file(args.file_path)
            results.append({'type': 'file', 'value': args.file_path, 'virustotal': upload_result})
        else:
            print("Error: VirusTotal API key required for file uploads")
    
    # Batch analysis
    if args.file:
        print(f"\nLoading indicators from: {args.file}")
        indicators = load_indicators_from_file(args.file)
        print(f"Found {len(indicators)} indicators\n")
        
        for idx, indicator in enumerate(indicators, 1):
            print(f"[{idx}/{len(indicators)}] Analyzing {indicator['type']}: {indicator['value']}")
            result = analyze_indicator(
                indicator['type'],
                indicator['value'],
                analyzers,
                requested_services
            )
            results.append(result)
            
            # Rate limiting delay
            if idx < len(indicators):
                time.sleep(1)
        
        # Auto-generate markdown report if output not specified
        if not args.output and not args.format:
            # Generate default filename with timestamp
            from datetime import datetime
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            default_output = f"threat_intel_report_{timestamp}.md"
            args.output = default_output
            args.format = "markdown"
            print(f"\nAuto-saving report to: {default_output}")
    
    # Generate report
    if results:
        reporter = ReportGenerator(results)
        
        if args.format == 'console':
            reporter.print_console_report(detailed=args.detailed)
            
            # Print summary stats
            stats = reporter.generate_summary_stats()
            print("\n" + "="*80)
            print("SUMMARY STATISTICS")
            print("="*80)
            print(f"Total Indicators: {stats['total_indicators']}")
            print(f"Average Threat Score: {stats['average_threat_score']:.1f}/100")
            print("\nThreat Distribution:")
            for level, count in stats['threat_distribution'].items():
                if count > 0:
                    print(f"  {level.capitalize()}: {count}")
            print("="*80)
        
        elif args.format == 'json':
            if args.output:
                reporter.generate_json_report(args.output)
            else:
                print(reporter.generate_json_report())
        
        elif args.format == 'markdown':
            if args.output:
                reporter.generate_markdown_report(args.output)
                print(f"\n✓ Markdown report saved to: {args.output}")
            else:
                print(reporter.generate_markdown_report())
    
    else:
        print("\nNo indicators to analyze. Use --ip, --domain, --url, --hash, or --file")
        print("Run with --help for usage information")


if __name__ == "__main__":
    main()
