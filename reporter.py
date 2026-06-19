"""
Report Generator Module
Produces audit logs and final security summary reports.
"""

import os
import json
from datetime import datetime
from pathlib import Path
from collections import Counter


class ReportGenerator:
    def __init__(self, report_dir: str):
        self.report_dir = report_dir
        Path(report_dir).mkdir(parents=True, exist_ok=True)

    def generate_report(self, events: list, alerts: list):
        """Generate both JSON and human-readable TXT audit reports."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        json_path = os.path.join(self.report_dir, f"audit_report_{timestamp}.json")
        txt_path = os.path.join(self.report_dir, f"audit_report_{timestamp}.txt")

        summary = self._build_summary(events, alerts)

        self._write_json_report(json_path, summary, events, alerts)
        self._write_txt_report(txt_path, summary, events, alerts)

        print(f"\n[*] Reports saved:")
        print(f"    JSON: {json_path}")
        print(f"    TEXT: {txt_path}")
        return txt_path, json_path

    def _build_summary(self, events: list, alerts: list) -> dict:
        """Compute aggregate statistics."""
        event_types = Counter(e["event_type"] for e in events)
        statuses = Counter(e.get("status", "UNKNOWN") for e in events)
        sensitive_count = sum(1 for e in events if e.get("is_sensitive"))
        unauthorized_count = sum(1 for e in events if e.get("is_unauthorized"))
        integrity_failures = sum(
            1 for e in events
            if e.get("integrity") and not e["integrity"].get("match", True)
        )

        return {
            "report_generated": datetime.now().isoformat(),
            "total_events": len(events),
            "total_alerts": len(alerts),
            "event_type_breakdown": dict(event_types),
            "status_breakdown": dict(statuses),
            "sensitive_file_events": sensitive_count,
            "unauthorized_movements": unauthorized_count,
            "integrity_failures": integrity_failures,
            "risk_level": self._compute_risk(alerts, unauthorized_count, integrity_failures)
        }

    @staticmethod
    def _compute_risk(alerts, unauthorized_count, integrity_failures) -> str:
        if integrity_failures > 0 or unauthorized_count > 5:
            return "CRITICAL"
        if len(alerts) > 10 or unauthorized_count > 0:
            return "HIGH"
        if len(alerts) > 0:
            return "MEDIUM"
        return "LOW"

    def _write_json_report(self, path: str, summary: dict, events: list, alerts: list):
        report = {
            "summary": summary,
            "alerts": alerts,
            "events": events
        }
        with open(path, "w") as f:
            json.dump(report, f, indent=2, default=str)

    def _write_txt_report(self, path: str, summary: dict, events: list, alerts: list):
        sep = "=" * 70
        with open(path, "w") as f:
            f.write(f"{sep}\n")
            f.write("        SECURE FILE TRANSFER MONITOR — AUDIT REPORT\n")
            f.write(f"{sep}\n")
            f.write(f"Generated : {summary['report_generated']}\n")
            f.write(f"Risk Level: {summary['risk_level']}\n\n")

            f.write(f"{'─'*70}\n")
            f.write("SUMMARY\n")
            f.write(f"{'─'*70}\n")
            f.write(f"  Total Events Logged      : {summary['total_events']}\n")
            f.write(f"  Total Alerts Triggered   : {summary['total_alerts']}\n")
            f.write(f"  Sensitive File Events    : {summary['sensitive_file_events']}\n")
            f.write(f"  Unauthorized Movements   : {summary['unauthorized_movements']}\n")
            f.write(f"  Integrity Failures       : {summary['integrity_failures']}\n\n")

            f.write(f"  Event Type Breakdown:\n")
            for etype, count in summary["event_type_breakdown"].items():
                f.write(f"    {etype:<15} : {count}\n")
            f.write("\n")

            f.write(f"{'─'*70}\n")
            f.write("SECURITY ALERTS\n")
            f.write(f"{'─'*70}\n")
            if not alerts:
                f.write("  No security alerts triggered.\n\n")
            else:
                for i, alert in enumerate(alerts, 1):
                    f.write(f"\n  [{i}] {alert['timestamp']}\n")
                    f.write(f"      Type  : {alert['event_type']}\n")
                    f.write(f"      File  : {alert['src_path']}\n")
                    if alert.get("dest_path"):
                        f.write(f"      Dest  : {alert['dest_path']}\n")
                    if alert.get("integrity") and not alert["integrity"].get("match", True):
                        f.write(f"      Hash  : MISMATCH DETECTED\n")
                f.write("\n")

            f.write(f"{'─'*70}\n")
            f.write("FULL EVENT LOG\n")
            f.write(f"{'─'*70}\n")
            for event in events:
                status = event.get("status", "NORMAL")
                flag = "!!" if status in ("VIOLATION", "INTEGRITY_FAIL") else "  "
                f.write(
                    f"  {flag} [{event['timestamp']}] {event['event_type']:<10} "
                    f"| {status:<15} | {event['src_path']}\n"
                )

            f.write(f"\n{sep}\n")
            f.write("END OF REPORT\n")
            f.write(f"{sep}\n")
