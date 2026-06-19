# 🔒 Secure File Transfer Monitoring System

A Python-based **file system monitoring and security auditing** tool that detects unauthorized file movements, verifies file integrity using SHA256 hashing, and generates detailed audit reports.

---

## 📁 Project Structure

```
secure-file-transfer-monitor/
├── monitor.py           # Main monitoring engine (watchdog-based)
├── integrity.py         # SHA256/MD5 hash computation & tamper detection
├── detector.py          # Sensitive file & suspicious destination detection
├── logger.py            # Event logging & alert generation
├── reporter.py          # Audit report generation (TXT + JSON)
├── config_loader.py     # Configuration management
├── demo_simulation.py   # Demo script to simulate file events
├── requirements.txt     # Python dependencies
├── config/
│   └── settings.json    # Configuration (watch dirs, sensitive paths, etc.)
├── logs/                # Auto-created: event logs, hash DB
├── reports/             # Auto-created: audit reports
└── tests/
    └── test_all.py      # Full unit test suite
```

---

## 🚀 Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/PratikT33/secure-file-transfer-monitor.git
cd secure-file-transfer-monitor
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure settings
Edit `config/settings.json` to set:
- **watch_dirs** — directories to monitor
- **sensitive_dirs** — folders containing sensitive data
- **restricted_files** — specific files that must not be moved
- **suspicious_destinations** — USB paths, cloud folders, network shares

---

## ▶️ Running the Monitor

```bash
python monitor.py
```

The monitor will:
1. Build a baseline hash database for all watched files
2. Watch for filesystem events (create, modify, move, delete)
3. Flag sensitive file access and suspicious destinations
4. Verify integrity via SHA256 hash comparison
5. Log all events and trigger alerts on violations
6. On exit (`Ctrl+C`), generate a full audit report in `reports/`

---

## 🎮 Running the Demo

In Terminal 1:
```bash
python monitor.py
```

In Terminal 2:
```bash
python demo_simulation.py
```

The demo simulates: normal file creation, sensitive file tampering, bulk exfiltration to a suspicious folder, credentials file creation, and file deletion.

---

## 🧪 Running Tests

```bash
python -m pytest tests/test_all.py -v
# or
python tests/test_all.py
```

**Test coverage includes:**
- SHA256 hash computation & storage
- Tamper detection (hash mismatch)
- Transfer integrity verification
- Sensitive file classification
- Suspicious destination detection
- Logger event & alert recording
- Report generation (TXT & JSON)

---

## 📊 Output Examples

### Console Alert
```
  ============================================================
  🚨 SECURITY ALERT: [ALERT] TYPE=MOVED | FILE=./test_zone/sensitive/private.key | REASON=SENSITIVE FILE DETECTED, SUSPICIOUS DESTINATION
  ============================================================
```

### Audit Report (TXT)
```
======================================================================
        SECURE FILE TRANSFER MONITOR — AUDIT REPORT
======================================================================
Generated : 2025-06-01T14:32:11
Risk Level: CRITICAL

Event Type Breakdown:
  CREATED         : 52
  MODIFIED        : 3
  MOVED           : 1
  DELETED         : 1

SECURITY ALERTS
  [1] Sensitive file moved to suspicious destination
  [2] Integrity mismatch detected on private.key
```

---

## ⚙️ Configuration Reference (`config/settings.json`)

| Key | Description |
|-----|-------------|
| `watch_dirs` | List of directories to actively monitor |
| `sensitive_dirs` | Directories whose contents are flagged as sensitive |
| `restricted_files` | Specific file paths that trigger alerts on any movement |
| `suspicious_destinations` | Paths/patterns that flag unauthorized exfiltration |
| `log_file` | Path for the event log file |
| `hash_db` | Path for the SHA256 hash baseline database |
| `report_dir` | Directory where audit reports are saved |

---

## 🛡️ Security Techniques Used

| Technique | Implementation |
|-----------|---------------|
| Filesystem Monitoring | `watchdog` library event handlers |
| Hash-based Integrity | SHA256 via `hashlib` |
| Sensitive File Detection | Path matching + extension + keyword analysis |
| Suspicious Destination Detection | USB, cloud, network share pattern matching |
| Audit Logging | Python `logging` module (file + console) |
| Report Generation | JSON + human-readable TXT reports |

---

## 📚 Learning Outcomes

- Filesystem event monitoring with `watchdog`
- SHA256-based tamper detection
- Data Loss Prevention (DLP) concepts
- Insider threat detection patterns
- Blue team defensive monitoring techniques

---

## 👤 Author

**Pratik T** — Network Security & Cybersecurity Project  
GitHub: [@PratikT33](https://github.com/PratikT33)

---

## 📄 License

MIT License — for academic/educational use.
