"""
Unauthorized Access & Suspicious Transfer Detector Module
Identifies sensitive file access and suspicious destinations.
"""

import os
import re
from pathlib import Path


class UnauthorizedAccessDetector:
    def __init__(self, sensitive_dirs: list, restricted_files: list, suspicious_destinations: list):
        self.sensitive_dirs = [os.path.normpath(d) for d in sensitive_dirs]
        self.restricted_files = [os.path.normpath(f) for f in restricted_files]
        self.suspicious_destinations = suspicious_destinations

        # Compile suspicious destination patterns (regex-friendly)
        self._suspicious_patterns = self._build_patterns(suspicious_destinations)

        # Common sensitive file extensions
        self.sensitive_extensions = {
            ".pem", ".key", ".pfx", ".p12", ".crt", ".cer",   # Certs & keys
            ".kdbx", ".keepass",                                 # Password managers
            ".sql", ".db", ".sqlite", ".sqlite3",               # Databases
            ".bak", ".backup",                                   # Backups
            ".env", ".ini", ".cfg", ".conf",                    # Configs
            ".docx", ".xlsx", ".pdf",                           # Documents
            ".zip", ".tar", ".gz", ".7z", ".rar",              # Archives
        }

        # Keywords in filenames that flag sensitivity
        self.sensitive_keywords = [
            "password", "passwd", "secret", "credential", "private",
            "confidential", "classified", "restricted", "sensitive",
            "token", "api_key", "apikey", "auth", "login",
            "id_rsa", "id_dsa", "shadow", "master"
        ]

    def _build_patterns(self, destinations: list) -> list:
        """Build regex patterns from suspicious destination strings."""
        patterns = []
        for dest in destinations:
            # Normalize and escape for regex
            normalized = dest.replace("\\", "/").lower()
            patterns.append(re.compile(re.escape(normalized), re.IGNORECASE))
        return patterns

    def is_sensitive(self, filepath: str) -> bool:
        """
        Determine if a file is sensitive based on:
        1. Located in a sensitive directory
        2. In the restricted files list
        3. Sensitive extension
        4. Sensitive filename keyword
        """
        if not filepath:
            return False

        norm_path = os.path.normpath(filepath)
        path_lower = filepath.lower().replace("\\", "/")

        # Check restricted files list
        if norm_path in self.restricted_files:
            return True

        # Check if under sensitive directories
        for sens_dir in self.sensitive_dirs:
            try:
                Path(norm_path).relative_to(sens_dir)
                return True
            except ValueError:
                continue

        # Check extension
        _, ext = os.path.splitext(filepath)
        if ext.lower() in self.sensitive_extensions:
            return True

        # Check filename keywords
        filename = os.path.basename(filepath).lower()
        for keyword in self.sensitive_keywords:
            if keyword in filename:
                return True

        return False

    def is_suspicious_destination(self, dest_path: str) -> bool:
        """
        Check if destination path is suspicious.
        Matches against USB, cloud sync, network shares, unknown dirs.
        """
        if not dest_path:
            return False

        dest_normalized = dest_path.replace("\\", "/").lower()

        for pattern in self._suspicious_patterns:
            if pattern.search(dest_normalized):
                return True

        # Detect common cloud sync folders
        cloud_indicators = [
            "dropbox", "onedrive", "google drive", "googledrive",
            "icloud", "box sync", "sharepoint", "nextcloud"
        ]
        for indicator in cloud_indicators:
            if indicator in dest_normalized:
                return True

        # Detect USB/removable drives (Windows: D:\, E:\, etc. — Linux: /media/, /mnt/usb*)
        if re.match(r'^[d-z]:[/\\]', dest_path, re.IGNORECASE):  # Windows removable
            return True
        if re.match(r'^/media/', dest_path) or re.match(r'^/mnt/usb', dest_path):
            return True

        # Detect network shares (\\server\share or //server/share)
        if dest_path.startswith("\\\\") or dest_path.startswith("//"):
            return True

        return False

    def classify_event(self, src_path: str, dest_path: str = None) -> dict:
        """
        Full classification of a file event.
        Returns a structured dict with sensitivity and risk level.
        """
        sensitive = self.is_sensitive(src_path)
        suspicious = self.is_suspicious_destination(dest_path) if dest_path else False

        if sensitive and suspicious:
            risk = "CRITICAL"
        elif sensitive or suspicious:
            risk = "HIGH"
        else:
            risk = "LOW"

        return {
            "src_path": src_path,
            "dest_path": dest_path,
            "is_sensitive": sensitive,
            "is_suspicious_dest": suspicious,
            "risk_level": risk
        }
