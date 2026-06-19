"""
Test Suite for Secure File Transfer Monitoring System
Tests integrity checking, detection logic, and logging.
"""

import os
import sys
import json
import tempfile
import unittest

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from integrity import IntegrityChecker
from detector import UnauthorizedAccessDetector
from logger import TransferLogger
from reporter import ReportGenerator


class TestIntegrityChecker(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.hash_db = os.path.join(self.tmpdir, "hash_db.json")
        self.checker = IntegrityChecker(self.hash_db)

    def test_compute_hash_sha256(self):
        fpath = os.path.join(self.tmpdir, "test.txt")
        with open(fpath, "w") as f:
            f.write("hello world")
        result = IntegrityChecker.compute_hash(fpath)
        self.assertIsNotNone(result)
        self.assertEqual(len(result), 64)  # SHA256 hex length

    def test_compute_and_store(self):
        fpath = os.path.join(self.tmpdir, "store_test.txt")
        with open(fpath, "w") as f:
            f.write("store me")
        h = self.checker.compute_and_store(fpath)
        self.assertIsNotNone(h)
        self.assertIn(fpath, self.checker.get_all_hashes())

    def test_verify_ok(self):
        fpath = os.path.join(self.tmpdir, "verify_ok.txt")
        with open(fpath, "w") as f:
            f.write("unchanged")
        self.checker.compute_and_store(fpath)
        result = self.checker.verify(fpath)
        self.assertTrue(result["match"])

    def test_verify_tampered(self):
        fpath = os.path.join(self.tmpdir, "verify_tamper.txt")
        with open(fpath, "w") as f:
            f.write("original content")
        self.checker.compute_and_store(fpath)

        # Tamper the file
        with open(fpath, "w") as f:
            f.write("tampered content!")

        result = self.checker.verify(fpath)
        self.assertFalse(result["match"])
        self.assertEqual(result["status"], "TAMPERED")

    def test_verify_transfer(self):
        src = os.path.join(self.tmpdir, "src.txt")
        dst = os.path.join(self.tmpdir, "dst.txt")
        with open(src, "w") as f:
            f.write("transfer data")
        with open(dst, "w") as f:
            f.write("transfer data")
        self.checker.compute_and_store(src)
        result = self.checker.verify_transfer(src, dst)
        self.assertTrue(result["match"])

    def test_verify_transfer_corruption(self):
        src = os.path.join(self.tmpdir, "src2.txt")
        dst = os.path.join(self.tmpdir, "dst2.txt")
        with open(src, "w") as f:
            f.write("original data")
        with open(dst, "w") as f:
            f.write("corrupted data!")
        self.checker.compute_and_store(src)
        result = self.checker.verify_transfer(src, dst)
        self.assertFalse(result["match"])

    def test_nonexistent_file(self):
        result = IntegrityChecker.compute_hash("/nonexistent/path/file.txt")
        self.assertIsNone(result)


class TestUnauthorizedAccessDetector(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        sensitive_dir = os.path.join(self.tmpdir, "sensitive")
        os.makedirs(sensitive_dir, exist_ok=True)

        self.detector = UnauthorizedAccessDetector(
            sensitive_dirs=[sensitive_dir],
            restricted_files=[os.path.join(self.tmpdir, "restricted.txt")],
            suspicious_destinations=["/mnt/usb", "\\\\fileserver", "unknown_dest"]
        )

    def test_sensitive_directory(self):
        sensitive_file = os.path.join(self.tmpdir, "sensitive", "data.txt")
        self.assertTrue(self.detector.is_sensitive(sensitive_file))

    def test_restricted_file(self):
        restricted = os.path.join(self.tmpdir, "restricted.txt")
        self.assertTrue(self.detector.is_sensitive(restricted))

    def test_sensitive_extension(self):
        self.assertTrue(self.detector.is_sensitive("/some/path/secret.key"))
        self.assertTrue(self.detector.is_sensitive("/some/path/backup.bak"))

    def test_sensitive_keyword_in_name(self):
        self.assertTrue(self.detector.is_sensitive("/home/user/id_rsa"))
        self.assertTrue(self.detector.is_sensitive("/tmp/password_list.txt"))

    def test_normal_file(self):
        self.assertFalse(self.detector.is_sensitive("/home/user/notes.txt"))

    def test_suspicious_destination_usb(self):
        self.assertTrue(self.detector.is_suspicious_destination("/mnt/usb/data"))

    def test_suspicious_destination_network(self):
        self.assertTrue(self.detector.is_suspicious_destination("\\\\fileserver\\share"))

    def test_suspicious_destination_unknown(self):
        self.assertTrue(self.detector.is_suspicious_destination("/tmp/unknown_dest/"))

    def test_safe_destination(self):
        self.assertFalse(self.detector.is_suspicious_destination("/home/user/documents"))

    def test_windows_removable_drive(self):
        self.assertTrue(self.detector.is_suspicious_destination("E:\\files\\"))

    def test_classify_critical(self):
        result = self.detector.classify_event(
            os.path.join(self.tmpdir, "sensitive", "secret.key"),
            "/mnt/usb/dump"
        )
        self.assertEqual(result["risk_level"], "CRITICAL")

    def test_classify_low(self):
        result = self.detector.classify_event("/home/user/readme.txt", "/home/user/docs")
        self.assertEqual(result["risk_level"], "LOW")


class TestTransferLogger(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        log_file = os.path.join(self.tmpdir, "test.log")
        self.logger = TransferLogger(log_file)

    def test_log_event_normal(self):
        self.logger.log_event("CREATED", "/tmp/file.txt", None, False, False, None)
        events = self.logger.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "CREATED")
        self.assertEqual(events[0]["status"], "NORMAL")

    def test_log_event_violation(self):
        self.logger.log_event("MOVED", "/sensitive/data.txt", "/mnt/usb/data.txt",
                               True, True, None)
        events = self.logger.get_events()
        self.assertEqual(events[-1]["status"], "VIOLATION")

    def test_log_alert(self):
        self.logger.log_alert("COPIED", "/sensitive/file.txt", "/mnt/usb/file.txt", None)
        alerts = self.logger.get_alerts()
        self.assertEqual(len(alerts), 1)


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.reporter = ReportGenerator(self.tmpdir)

    def test_generate_report_empty(self):
        txt_path, json_path = self.reporter.generate_report([], [])
        self.assertTrue(os.path.exists(txt_path))
        self.assertTrue(os.path.exists(json_path))

    def test_report_json_structure(self):
        events = [{
            "timestamp": "2025-01-01T10:00:00",
            "event_type": "CREATED",
            "src_path": "/tmp/file.txt",
            "dest_path": None,
            "is_sensitive": False,
            "is_unauthorized": False,
            "integrity": None,
            "status": "NORMAL"
        }]
        _, json_path = self.reporter.generate_report(events, [])
        with open(json_path) as f:
            data = json.load(f)
        self.assertIn("summary", data)
        self.assertIn("events", data)
        self.assertEqual(data["summary"]["total_events"], 1)


if __name__ == "__main__":
    print("=" * 60)
    print("  Secure File Transfer Monitor — Test Suite")
    print("=" * 60)
    unittest.main(verbosity=2)
