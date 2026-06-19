"""
Configuration Loader
Loads and validates settings from config/settings.json
"""

import os
import json
from pathlib import Path


DEFAULT_CONFIG = {
    "watch_dirs": ["./test_zone"],
    "sensitive_dirs": ["./test_zone/sensitive"],
    "restricted_files": [],
    "suspicious_destinations": [
        "D:\\", "E:\\", "F:\\",
        "/media/", "/mnt/usb",
        "Dropbox", "OneDrive", "Google Drive",
        "\\\\server", "unknown_dest"
    ],
    "log_file": "logs/transfer_monitor.log",
    "hash_db": "logs/hash_db.json",
    "report_dir": "reports"
}


def load_config(config_path: str = "config/settings.json") -> dict:
    """
    Load configuration from JSON file.
    Falls back to defaults if file is missing or invalid.
    """
    if os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                user_config = json.load(f)
            # Merge with defaults (user config takes priority)
            config = {**DEFAULT_CONFIG, **user_config}
            print(f"[*] Config loaded from: {config_path}")
            return config
        except (json.JSONDecodeError, IOError) as e:
            print(f"[!] Error reading config ({e}), using defaults.")
    else:
        print(f"[!] Config file not found at '{config_path}', using defaults.")
        _write_default_config(config_path)

    return DEFAULT_CONFIG.copy()


def _write_default_config(config_path: str):
    """Write default config to disk for user reference."""
    Path(config_path).parent.mkdir(parents=True, exist_ok=True)
    with open(config_path, "w") as f:
        json.dump(DEFAULT_CONFIG, f, indent=2)
    print(f"[*] Default config written to: {config_path}")
