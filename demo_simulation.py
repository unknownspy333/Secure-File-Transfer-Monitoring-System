"""
Demo Script — Secure File Transfer Monitoring System
Simulates file transfer events to showcase the monitoring system.
Run this WHILE monitor.py is running in another terminal.
"""

import os
import shutil
import time

DEMO_DIR = "./test_zone"
SENSITIVE_DIR = "./test_zone/sensitive"
NORMAL_DIR = "./test_zone/normal"
DEST_DIR = "./test_zone/unknown_dest"   # flagged as suspicious

def setup():
    for d in [DEMO_DIR, SENSITIVE_DIR, NORMAL_DIR, DEST_DIR]:
        os.makedirs(d, exist_ok=True)
    print("[*] Demo directories created.\n")

def pause(msg=""):
    if msg:
        print(f"\n  >> {msg}")
    time.sleep(1.5)

def demo():
    setup()
    print("=" * 60)
    print("  DEMO: Simulating File Transfer Events")
    print("=" * 60)

    # 1. Normal file creation
    pause("Creating a normal file...")
    normal_file = os.path.join(NORMAL_DIR, "readme.txt")
    with open(normal_file, "w") as f:
        f.write("This is a normal, non-sensitive file.\n")
    print(f"  Created: {normal_file}")

    # 2. Sensitive file creation
    pause("Creating a SENSITIVE file (private.key)...")
    sensitive_file = os.path.join(SENSITIVE_DIR, "private.key")
    with open(sensitive_file, "w") as f:
        f.write("-----BEGIN RSA PRIVATE KEY-----\nMOCK_KEY_DATA\n-----END RSA PRIVATE KEY-----\n")
    print(f"  Created: {sensitive_file}")

    # 3. Normal file modification
    pause("Modifying normal file...")
    with open(normal_file, "a") as f:
        f.write("Appended some more content.\n")
    print(f"  Modified: {normal_file}")

    # 4. File tampering (modification of sensitive file after baseline)
    pause("TAMPERING with sensitive file...")
    with open(sensitive_file, "w") as f:
        f.write("TAMPERED KEY CONTENT — UNAUTHORIZED MODIFICATION\n")
    print(f"  Tampered: {sensitive_file}")

    # 5. Suspicious move — sensitive file to suspicious destination
    pause("Moving sensitive file to SUSPICIOUS DESTINATION (unknown_dest)...")
    dest_key = os.path.join(DEST_DIR, "private.key")
    shutil.copy2(sensitive_file, dest_key)
    print(f"  Copied to suspicious dest: {dest_key}")

    # 6. Large batch of file writes (simulating bulk transfer)
    pause("Simulating BULK file transfer (50 files)...")
    bulk_dir = os.path.join(DEST_DIR, "bulk")
    os.makedirs(bulk_dir, exist_ok=True)
    for i in range(50):
        with open(os.path.join(bulk_dir, f"file_{i:03d}.dat"), "w") as f:
            f.write(f"Data chunk {i}\n" * 10)
    print(f"  Created 50 files in: {bulk_dir}")

    # 7. Credentials file dropped
    pause("Creating a credentials file (passwords.txt)...")
    creds_file = os.path.join(NORMAL_DIR, "passwords.txt")
    with open(creds_file, "w") as f:
        f.write("admin:hunter2\nroot:toor\n")
    print(f"  Created: {creds_file}")

    # 8. Deletion of sensitive file
    pause("Deleting sensitive file...")
    if os.path.exists(sensitive_file):
        os.remove(sensitive_file)
    print(f"  Deleted: {sensitive_file}")

    print("\n" + "=" * 60)
    print("  Demo complete! Check logs/ and reports/ directories.")
    print("=" * 60)


if __name__ == "__main__":
    demo()
