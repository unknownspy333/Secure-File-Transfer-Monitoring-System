"""
File Integrity Checker Module
Computes, stores, and verifies SHA256/MD5 hashes for tamper detection.
"""

import os
import json
import hashlib
from datetime import datetime
from pathlib import Path


class IntegrityChecker:
    def __init__(self, hash_db_path: str):
        self.hash_db_path = hash_db_path
        self.hash_db = self._load_db()

        # Ensure directory exists
        Path(hash_db_path).parent.mkdir(parents=True, exist_ok=True)

    def _load_db(self) -> dict:
        """Load existing hash database from disk."""
        if os.path.exists(self.hash_db_path):
            try:
                with open(self.hash_db_path, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}

    def _save_db(self):
        """Persist hash database to disk."""
        with open(self.hash_db_path, "w") as f:
            json.dump(self.hash_db, f, indent=2)

    @staticmethod
    def compute_hash(filepath: str, algorithm: str = "sha256") -> str | None:
        """
        Compute the hash of a file.
        Supports: sha256, md5, sha1
        Returns None if file cannot be read.
        """
        try:
            h = hashlib.new(algorithm)
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (IOError, PermissionError, FileNotFoundError):
            return None

    def compute_and_store(self, filepath: str, algorithm: str = "sha256") -> str | None:
        """Compute hash and store in baseline database."""
        file_hash = self.compute_hash(filepath, algorithm)
        if file_hash:
            self.hash_db[filepath] = {
                "hash": file_hash,
                "algorithm": algorithm,
                "recorded_at": datetime.now().isoformat()
            }
            self._save_db()
        return file_hash

    def verify(self, filepath: str) -> dict:
        """
        Verify a file against its baseline hash.
        Returns dict with: match (bool), expected, actual, algorithm.
        """
        current_hash = self.compute_hash(filepath)

        if filepath not in self.hash_db:
            # No baseline; store current as new baseline
            self.compute_and_store(filepath)
            return {
                "match": True,
                "status": "NEW_FILE",
                "expected": current_hash,
                "actual": current_hash,
                "algorithm": "sha256"
            }

        baseline = self.hash_db[filepath]
        expected = baseline["hash"]
        match = (current_hash == expected)

        result = {
            "match": match,
            "status": "OK" if match else "TAMPERED",
            "expected": expected,
            "actual": current_hash,
            "algorithm": baseline["algorithm"],
            "baseline_recorded": baseline.get("recorded_at", "unknown")
        }

        # Update baseline if not tampered
        if match:
            self.compute_and_store(filepath, baseline["algorithm"])

        return result

    def verify_transfer(self, src_path: str, dest_path: str) -> dict:
        """
        Verify that a transferred file matches the source hash.
        Returns integrity comparison result.
        """
        src_hash = self.hash_db.get(src_path, {}).get("hash") or self.compute_hash(src_path)
        dest_hash = self.compute_hash(dest_path)

        match = (src_hash == dest_hash) if (src_hash and dest_hash) else False

        result = {
            "match": match,
            "status": "OK" if match else "TRANSFER_CORRUPTION",
            "src_hash": src_hash,
            "dest_hash": dest_hash,
            "expected": src_hash,
            "actual": dest_hash,
            "algorithm": "sha256"
        }

        if dest_path and dest_hash:
            self.hash_db[dest_path] = {
                "hash": dest_hash,
                "algorithm": "sha256",
                "recorded_at": datetime.now().isoformat()
            }
            self._save_db()

        return result

    def get_all_hashes(self) -> dict:
        """Return the full hash database."""
        return self.hash_db

    def remove_entry(self, filepath: str):
        """Remove a file from hash database (e.g., on deletion)."""
        if filepath in self.hash_db:
            del self.hash_db[filepath]
            self._save_db()
