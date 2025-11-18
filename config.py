"""
Configuration Manager Module
=============================

This module handles loading and managing API keys and configuration
settings for the Threat Intelligence Toolkit.

Classes:
    ConfigManager: Manages configuration from files and environment variables
"""

import os
import json
import configparser
from pathlib import Path
from typing import Dict, Optional


class ConfigManager:
    """
    Configuration Manager
    
    Handles loading API keys and configuration from multiple sources:
    1. Configuration file (~/.threat_intel_toolkit.conf)
    2. Environment variables
    3. Direct parameter passing
    
    Priority: Environment variables > Config file > Defaults
    
    Attributes:
        config_file (Path): Path to configuration file
        config (Dict): Loaded configuration dictionary
    """
    
    DEFAULT_CONFIG_FILE = Path.home() / ".threat_intel_toolkit.conf"
    
    def __init__(self, config_file: Optional[Path] = None):
        """
        Initialize configuration manager.
        
        Args:
            config_file: Optional path to config file (default: ~/.threat_intel_toolkit.conf)
            
        Example:
            >>> config = ConfigManager()
            >>> vt_key = config.get_api_key('virustotal')
        """
        self.config_file = config_file or self.DEFAULT_CONFIG_FILE
        self.config = self._load_config()
    
    def _load_config(self) -> Dict:
        """
        Load configuration from file and environment variables.
        
        Returns:
            Dictionary containing configuration
        """
        config = {
            "api_keys": {},
            "settings": {}
        }
        
        # Load from config file if it exists
        if self.config_file.exists():
            if self.config_file.suffix == '.json':
                config.update(self._load_json_config())
            else:
                config.update(self._load_ini_config())
        
        # Override with environment variables
        config["api_keys"]["virustotal"] = os.getenv(
            "VT_API_KEY",
            config["api_keys"].get("virustotal", "")
        )
        config["api_keys"]["abuseipdb"] = os.getenv(
            "ABUSEIPDB_API_KEY",
            config["api_keys"].get("abuseipdb", "")
        )
        config["api_keys"]["urlscan"] = os.getenv(
            "URLSCAN_API_KEY",
            config["api_keys"].get("urlscan", "")
        )
        
        return config
    
    def _load_json_config(self) -> Dict:
        """
        Load configuration from JSON file.
        
        Returns:
            Dictionary containing configuration
        """
        try:
            with open(self.config_file, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading JSON config: {e}")
            return {"api_keys": {}, "settings": {}}
    
    def _load_ini_config(self) -> Dict:
        """
        Load configuration from INI file.
        
        Returns:
            Dictionary containing configuration
        """
        try:
            parser = configparser.ConfigParser()
            parser.read(self.config_file)
            
            config = {
                "api_keys": {},
                "settings": {}
            }
            
            if "api_keys" in parser:
                config["api_keys"] = dict(parser["api_keys"])
            
            if "settings" in parser:
                config["settings"] = dict(parser["settings"])
            
            return config
        except Exception as e:
            print(f"Error loading INI config: {e}")
            return {"api_keys": {}, "settings": {}}
    
    def get_api_key(self, service: str) -> str:
        """
        Get API key for a specific service.
        
        Args:
            service: Service name ("virustotal", "abuseipdb", or "urlscan")
            
        Returns:
            API key string (empty if not found)
            
        Example:
            >>> config = ConfigManager()
            >>> vt_key = config.get_api_key("virustotal")
            >>> if vt_key:
            ...     print("API key loaded successfully")
        """
        return self.config["api_keys"].get(service, "")
    
    def get_all_api_keys(self) -> Dict[str, str]:
        """
        Get all configured API keys.
        
        Returns:
            Dictionary mapping service names to API keys
            
        Example:
            >>> config = ConfigManager()
            >>> keys = config.get_all_api_keys()
            >>> print(f"Configured services: {list(keys.keys())}")
        """
        return self.config["api_keys"].copy()
    
    def has_api_key(self, service: str) -> bool:
        """
        Check if API key exists for a service.
        
        Args:
            service: Service name
            
        Returns:
            True if API key is configured, False otherwise
            
        Example:
            >>> config = ConfigManager()
            >>> if config.has_api_key("virustotal"):
            ...     # Proceed with analysis
            ...     pass
        """
        return bool(self.get_api_key(service))
    
    def get_setting(self, key: str, default: any = None) -> any:
        """
        Get a configuration setting.
        
        Args:
            key: Setting key
            default: Default value if setting not found
            
        Returns:
            Setting value or default
            
        Example:
            >>> config = ConfigManager()
            >>> timeout = config.get_setting("timeout", 30)
        """
        return self.config["settings"].get(key, default)
    
    def create_sample_config(self, output_path: Optional[Path] = None, 
                           format: str = "ini") -> None:
        """
        Create a sample configuration file.
        
        Args:
            output_path: Path where to create the config file (default: ~/.threat_intel_toolkit.conf)
            format: Configuration format ("ini" or "json")
            
        Example:
            >>> config = ConfigManager()
            >>> config.create_sample_config()
            >>> print("Sample config created. Edit it with your API keys.")
        """
        output_path = output_path or self.config_file
        
        if format == "json":
            self._create_sample_json_config(output_path)
        else:
            self._create_sample_ini_config(output_path)
    
    def _create_sample_json_config(self, output_path: Path) -> None:
        """Create sample JSON configuration file."""
        sample = {
            "api_keys": {
                "virustotal": "YOUR_VIRUSTOTAL_API_KEY",
                "abuseipdb": "YOUR_ABUSEIPDB_API_KEY",
                "urlscan": "YOUR_URLSCAN_API_KEY"
            },
            "settings": {
                "timeout": 30,
                "output_format": "json",
                "verbose": True
            }
        }
        
        with open(output_path, 'w') as f:
            json.dump(sample, f, indent=2)
        
        print(f"Sample configuration created: {output_path}")
        print("Edit the file and add your API keys.")
        print("\nGet API keys from:")
        print("  VirusTotal: https://www.virustotal.com/gui/join-us")
        print("  AbuseIPDB: https://www.abuseipdb.com/register")
        print("  URLScan.io: https://urlscan.io/user/signup")
    
    def _create_sample_ini_config(self, output_path: Path) -> None:
        """Create sample INI configuration file."""
        sample = """# Threat Intelligence Toolkit Configuration
# Get your API keys from:
#   VirusTotal: https://www.virustotal.com/gui/join-us
#   AbuseIPDB: https://www.abuseipdb.com/register
#   URLScan.io: https://urlscan.io/user/signup

[api_keys]
virustotal = YOUR_VIRUSTOTAL_API_KEY
abuseipdb = YOUR_ABUSEIPDB_API_KEY
urlscan = YOUR_URLSCAN_API_KEY

[settings]
timeout = 30
output_format = json
verbose = true
"""
        
        with open(output_path, 'w') as f:
            f.write(sample)
        
        print(f"Sample configuration created: {output_path}")
        print("Edit the file and add your API keys.")
    
    def validate_config(self) -> Dict[str, bool]:
        """
        Validate that required API keys are configured.
        
        Returns:
            Dictionary mapping service names to validation status
            
        Example:
            >>> config = ConfigManager()
            >>> validation = config.validate_config()
            >>> if not all(validation.values()):
            ...     print("Some API keys are missing!")
            ...     for service, valid in validation.items():
            ...         if not valid:
            ...             print(f"  Missing: {service}")
        """
        required_services = ["virustotal", "abuseipdb", "urlscan"]
        
        validation = {}
        for service in required_services:
            api_key = self.get_api_key(service)
            validation[service] = bool(api_key and api_key != f"YOUR_{service.upper()}_API_KEY")
        
        return validation
    
    def print_config_status(self) -> None:
        """
        Print current configuration status.
        
        Displays which services are configured and ready to use.
        
        Example:
            >>> config = ConfigManager()
            >>> config.print_config_status()
        """
        print("\n" + "="*60)
        print("Configuration Status")
        print("="*60)
        
        validation = self.validate_config()
        
        for service, is_valid in validation.items():
            status = "✓ Configured" if is_valid else "✗ Missing"
            print(f"{service.capitalize():15} {status}")
        
        print("="*60)
        
        if not all(validation.values()):
            print("\nTo configure missing services:")
            print(f"1. Run: python -m threat_intel_toolkit --setup")
            print(f"2. Edit: {self.config_file}")
            print("3. Add your API keys")
        
        print()
