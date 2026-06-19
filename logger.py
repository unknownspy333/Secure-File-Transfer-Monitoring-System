"""
Transfer Logger Module
Handles all event logging and alert generation for the monitoring system.
"""

import os
import json
import logging
from datetime import datetime
from pathlib import Path


class TransferLogger:
    def __init__(self, log_file: str):
        self.log_file = log_file
        self._events = []
        self._alerts = []

        # Ensure log directory exists
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)

        # Setup Python logger
        logging.basicConfig(
            filename=log_file,
            level=logging.INFO,
            format="%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        self.file_logger = logging.getLogger("transfer_monitor")

        # Alert logger (separate file)
        alert_file = log_file.replace(".log", "_alerts.log")
        alert_handler = logging.FileHandler(alert_file)
        alert_handler.setLevel(logging.WARNING)
        alert_handler.setFormatter(
            logging.Formatter("%(asctime)s | ALERT | %(message)s", "%Y-%m-%d %H:%M:%S")
        )
        self.alert_logger = logging.getLogger("alert_logger")
        self.alert_logger.addHandler(alert_handler)
        self.alert_logger.setLevel(logging.WARNING)

    def log_event(self, event_type: str, src_path: str, dest_path,
                  is_sensitive: bool, is_unauthorized: bool, integrity_result: dict):
        """Record a file system event."""
        event = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "src_path": src_path,
            "dest_path": dest_path,
            "is_sensitive": is_sensitive,
            "is_unauthorized": is_unauthorized,
            "integrity": integrity_result,
            "status": self._determine_status(is_sensitive, is_unauthorized, integrity_result)
        }
        self._events.append(event)

        msg = (
            f"EVENT={event_type} | SRC={src_path} | DEST={dest_path or 'N/A'} | "
            f"SENSITIVE={is_sensitive} | UNAUTHORIZED={is_unauthorized} | "
            f"INTEGRITY={self._format_integrity(integrity_result)} | STATUS={event['status']}"
        )

        if event["status"] == "VIOLATION":
            self.file_logger.warning(msg)
            print(f"  [!] {msg}")
        else:
            self.file_logger.info(msg)
            print(f"  [+] {msg}")

    def log_alert(self, event_type: str, src_path: str, dest_path, integrity_result: dict):
        """Record a security alert."""
        alert = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "src_path": src_path,
            "dest_path": dest_path,
            "integrity": integrity_result
        }
        self._alerts.append(alert)

        reason = []
        if src_path:
            reason.append("SENSITIVE FILE DETECTED")
        if dest_path:
            reason.append("SUSPICIOUS DESTINATION")
        if integrity_result and not integrity_result.get("match", True):
            reason.append("INTEGRITY MISMATCH")

        alert_msg = (
            f"[ALERT] TYPE={event_type} | FILE={src_path} | "
            f"REASON={', '.join(reason)}"
        )
        self.alert_logger.warning(alert_msg)
        print(f"\n  {'='*60}")
        print(f"  🚨 SECURITY ALERT: {alert_msg}")
        print(f"  {'='*60}\n")

    def get_events(self):
        return self._events

    def get_alerts(self):
        return self._alerts

    @staticmethod
    def _determine_status(is_sensitive, is_unauthorized, integrity_result):
        if is_unauthorized:
            return "VIOLATION"
        if integrity_result and not integrity_result.get("match", True):
            return "INTEGRITY_FAIL"
        if is_sensitive:
            return "WARNING"
        return "NORMAL"

    @staticmethod
    def _format_integrity(integrity_result):
        if integrity_result is None:
            return "N/A"
        match = integrity_result.get("match", True)
        return "OK" if match else f"MISMATCH (expected={integrity_result.get('expected','?')[:8]}... got={integrity_result.get('actual','?')[:8]}...)"
