#!/usr/bin/env python3
"""
Easy wrapper for threat intelligence analyzer
Loads API keys from config file or environment variables
"""

import os
import sys
import configparser
from pathlib import Path

def load_config():
    """Load API keys from config file or environment"""
    config = {}
    
    # Try to load from config file
    config_file = Path.home() / ".threat_intel.conf"
    if config_file.exists():
        parser = configparser.ConfigParser()
        parser.read(config_file)
        
        if 'API_KEYS' in parser:
            config['vt_key'] = parser['API_KEYS'].get('virustotal', '')
            config['abuse_key'] = parser['API_KEYS'].get('abuseipdb', '')
            config['urlscan_key'] = parser['API_KEYS'].get('urlscan', '')
    
    # Override with environment variables if set
    config['vt_key'] = os.getenv('VT_API_KEY', config.get('vt_key', ''))
    config['abuse_key'] = os.getenv('ABUSE_API_KEY', config.get('abuse_key', ''))
    config['urlscan_key'] = os.getenv('URLSCAN_API_KEY', config.get('urlscan_key', ''))
    
    return config

def create_sample_config():
    """Create a sample configuration file"""
    config_file = Path.home() / ".threat_intel.conf"
    
    if config_file.exists():
        print(f"Config file already exists: {config_file}")
        return
    
    sample_config = """[API_KEYS]
# Get your API keys from:
# VirusTotal: https://www.virustotal.com/gui/join-us
# AbuseIPDB: https://www.abuseipdb.com/register
# URLscan.io: https://urlscan.io/user/signup

virustotal = YOUR_VIRUSTOTAL_API_KEY
abuseipdb = YOUR_ABUSEIPDB_API_KEY
urlscan = YOUR_URLSCAN_API_KEY
"""
    
    config_file.write_text(sample_config)
    print(f"Sample config created: {config_file}")
    print("Edit the file and add your API keys")

def main():
    import argparse
    from threat_intel_analyzer import ThreatIntelAnalyzer
    
    parser = argparse.ArgumentParser(
        description="Threat Intel Analyzer - Easy Mode"
    )
    
    parser.add_argument("--setup", action="store_true", 
                       help="Create sample config file")
    
    parser.add_argument("--ip", help="Analyze an IP address")
    parser.add_argument("--domain", help="Analyze a domain")
    parser.add_argument("--url", help="Analyze a URL")
    parser.add_argument("--file", help="Batch analyze from file")
    parser.add_argument("--output", help="Output Markdown file")
    
    args = parser.parse_args()
    
    if args.setup:
        create_sample_config()
        return
    
    # Load configuration
    config = load_config()
    
    if not all([config['vt_key'], config['abuse_key'], config['urlscan_key']]):
        print("Error: API keys not configured")
        print("\nOptions:")
        print("1. Run --setup to create config file, then edit ~/.threat_intel.conf")
        print("2. Set environment variables:")
        print("   export VT_API_KEY='your_key'")
        print("   export ABUSE_API_KEY='your_key'")
        print("   export URLSCAN_API_KEY='your_key'")
        sys.exit(1)
    
    # Create analyzer
    analyzer = ThreatIntelAnalyzer(
        vt_api_key=config['vt_key'],
        abuseipdb_api_key=config['abuse_key'],
        urlscan_api_key=config['urlscan_key']
    )
    
    results = []
    
    # Process requests
    if args.ip:
        results.append(analyzer.analyze_ip(args.ip))
    elif args.domain:
        results.append(analyzer.analyze_domain(args.domain))
    elif args.url:
        results.append(analyzer.analyze_url(args.url))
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
        parser.print_help()
        return
    
    # Generate report
    if results:
        analyzer.generate_report(results, args.output)

if __name__ == "__main__":
    main()
