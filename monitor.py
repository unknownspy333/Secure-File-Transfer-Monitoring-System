"""
Secure File Transfer Monitoring System
Core monitoring engine using watchdog for filesystem event detection.
"""

import os
import time
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from logger import TransferLogger
from integrity import IntegrityChecker
from detector import UnauthorizedAccessDetector
from reporter import ReportGenerator
from config_loader import load_config


class FileTransferHandler(FileSystemEventHandler):
    def __init__(self, config):
        super().__init__()
        self.config = config
        self.logger = TransferLogger(config["log_file"])
        self.integrity = IntegrityChecker(config["hash_db"])
        self.detector = UnauthorizedAccessDetector(
            config["sensitive_dirs"],
            config["restricted_files"],
            config["suspicious_destinations"]
        )
        self.reporter = ReportGenerator(config["report_dir"])

        # Pre-compute hashes for watched files on startup
        self._initialize_baseline()

    def _initialize_baseline(self):
        print("[*] Computing baseline hashes for monitored files...")
        for watch_dir in self.config["watch_dirs"]:
            if os.path.exists(watch_dir):
                for root, _, files in os.walk(watch_dir):
                    for fname in files:
                        fpath = os.path.join(root, fname)
                        self.integrity.compute_and_store(fpath)
        print("[*] Baseline complete.")

    def on_created(self, event):
        if event.is_directory:
            return
        self._handle_event("CREATED", event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        self._handle_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if event.is_directory:
            return
        self._handle_event("DELETED", event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        self._handle_move_event(event.src_path, event.dest_path)

    def _handle_event(self, event_type, src_path):
        is_sensitive = self.detector.is_sensitive(src_path)
        is_unauthorized = self.detector.is_suspicious_destination(src_path)

        integrity_result = None
        if event_type in ("MODIFIED", "CREATED") and os.path.exists(src_path):
            integrity_result = self.integrity.verify(src_path)

        self.logger.log_event(
            event_type=event_type,
            src_path=src_path,
            dest_path=None,
            is_sensitive=is_sensitive,
            is_unauthorized=is_unauthorized,
            integrity_result=integrity_result
        )

        if is_sensitive or is_unauthorized:
            self.logger.log_alert(event_type, src_path, None, integrity_result)

    def _handle_move_event(self, src_path, dest_path):
        is_sensitive = self.detector.is_sensitive(src_path)
        is_unauthorized = self.detector.is_suspicious_destination(dest_path)

        integrity_result = None
        if os.path.exists(dest_path):
            integrity_result = self.integrity.verify_transfer(src_path, dest_path)

        self.logger.log_event(
            event_type="MOVED",
            src_path=src_path,
            dest_path=dest_path,
            is_sensitive=is_sensitive,
            is_unauthorized=is_unauthorized,
            integrity_result=integrity_result
        )

        if is_sensitive or is_unauthorized or (integrity_result and not integrity_result["match"]):
            self.logger.log_alert("MOVED", src_path, dest_path, integrity_result)


def start_monitoring(config_path="config/settings.json"):
    config = load_config(config_path)
    handler = FileTransferHandler(config)

    observer = Observer()
    for watch_dir in config["watch_dirs"]:
        if os.path.exists(watch_dir):
            observer.schedule(handler, watch_dir, recursive=True)
            print(f"[+] Watching: {watch_dir}")
        else:
            print(f"[!] Directory not found, skipping: {watch_dir}")

    observer.start()
    print("[*] Secure File Transfer Monitor running. Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping monitor...")
        observer.stop()
        handler.reporter.generate_report(
            handler.logger.get_events(),
            handler.logger.get_alerts()
        )
        print("[*] Final report generated. Exiting.")

    observer.join()


if __name__ == "__main__":
    start_monitoring()
