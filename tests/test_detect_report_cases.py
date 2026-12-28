"""The PDF report, cases, and the record of who changed a rule."""
import os
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from flask import Flask

import cases
import database as db
import report
import rule_management
from detect_support import DetectionTestCase, sign_in


def add_alert(**fields):
    return db.insert_alert({"timestamp": datetime.utcnow().isoformat(), "rule_name": "Rule", "severity": "High",
                            "description": "d", "log_id": 1, "related_user": "bob", "related_ip": "10.0.0.5",
                            "mitre_id": "T1110", "mitre_technique": "Brute Force", **fields})


class Report(DetectionTestCase):
    def build(self):
        with patch.object(report, "REPORTS_DIR", os.path.join(self._tmp.name, "reports")):
            path = report.build_report("daily")
        self.assertGreater(os.path.getsize(path), 1000)

    def test_text_from_an_event_cannot_stop_the_report(self):
        for text in ("a\n" * 200, "x" * 20000, "word " * 4000, "<b>&amp;</i>", "\x00\x1b[31m", "\u202e\U0001f600", "\t"):
            with self.subTest(text=text[:12]):
                add_alert(related_user=text)
                add_alert(rule_name="[Sigma] " + text, mitre_id=text, mitre_technique=text, severity=text)
                self.build()

    def test_missing_values(self):
        add_alert(related_user=None, mitre_id=None, mitre_technique=None)
        add_alert(mitre_technique=None)
        self.build()

    def test_events_are_counted_not_loaded(self):
        db.insert_log({"timestamp": datetime.utcnow().isoformat(), "source": "s", "event_id": 1, "event_type": "t",
                       "user": "", "source_ip": "", "host": "", "message": ""})
        with patch.object(db, "get_logs_between", side_effect=AssertionError("loads every event into memory")):
            self.build()

    def test_long_text_stays_readable_in_its_column(self):
        self.assertEqual(report._cell("LAB\\administrator", 13), "LAB\\administr\nator")
        self.assertLessEqual(max(map(len, report._cell("a b " * 500, 13).split("\n"))), 13)
        self.assertLessEqual(report._cell("x" * 999, 13).count("\n"), 3)


class WebCase(DetectionTestCase):
    def setUp(self):
        super().setUp()
        app = Flask(__name__)
        app.secret_key = "t"
        app.register_blueprint(cases.bp)
        app.register_blueprint(rule_management.bp)
        self.client = app.test_client()
        sign_in(app, self.client)

    def post(self, path, body):
        return self.client.post(path, json=body)


class Cases(WebCase):
    def setUp(self):
        super().setUp()
        self.number = self.post("/api/cases", {"title": "t"}).get_json()["case_number"]
        self.url = f"/api/cases/{self.number}"

    def case(self):
        return self.client.get(self.url).get_json()

    def test_an_old_alert_is_still_found_as_evidence(self):
        old = add_alert(rule_name="Old but important")
        for _ in range(1001):
            add_alert()
        for reference in (old, str(old)):
            self.assertEqual(self.post(self.url + "/evidence", {
                "evidence_type": "alert", "reference_id": reference, "description": "see"}).status_code, 200)
        for item in self.case()["evidence"]:
            self.assertIn("Old but important", item["description"])

    def test_evidence_must_exist(self):
        log_id = db.insert_log({"timestamp": "t", "source": "Security", "event_id": 4625, "event_type": "FailedLogon",
                                "user": "bob", "source_ip": "10.0.0.5", "host": "pc", "message": "the message"})
        self.assertEqual(self.post(self.url + "/evidence", {
            "evidence_type": "log", "reference_id": log_id, "description": "see"}).status_code, 200)
        self.assertIn("the message", self.case()["evidence"][0]["description"])
        for kind in ("alert", "log"):
            for reference in (999, "abc", "1.5", -1, [1], {"a": 1}, "9" * 30, True):
                with self.subTest(kind=kind, reference=reference):
                    self.assertEqual(self.post(self.url + "/evidence", {
                        "evidence_type": kind, "reference_id": reference, "description": "x"}).status_code, 400)
        self.assertEqual(len(self.case()["evidence"]), 1)

    def test_wrong_types_are_refused(self):
        for path, bodies in (
                ("/api/cases", ([1], "x", {"title": 5}, {"title": "t", "description": []}, {"title": "t", "priority": []},
                                {"title": "t", "assigned_to": {"a": 1}}, {"title": " "})),
                (self.url + "/update", ([1], {"status": []}, {"priority": {}}, {"assigned_to": [1]}, {"resolution": {}})),
                (self.url + "/notes", ([1], {"note_text": 5}, {"note_text": ["a"]})),
                (self.url + "/evidence", ([1], {"description": 5}, {"evidence_type": [], "description": "x"}))):
            for body in bodies:
                with self.subTest(path=path, body=body):
                    self.assertEqual(self.post(path, body).status_code, 400)
        self.assertEqual(len(db.list_cases()), 1)

    def test_a_reopened_case_is_not_resolved(self):
        self.post(self.url + "/update", {"status": "Resolved"})
        first = self.case()["case"]["resolved_at"]
        self.post(self.url + "/update", {"status": "Closed"})
        self.assertEqual(self.case()["case"]["resolved_at"], first)
        self.post(self.url + "/update", {"status": "In Progress"})
        self.assertIsNone(self.case()["case"]["resolved_at"])
        self.post(self.url + "/update", {"status": "Resolved"})
        self.assertGreater(self.case()["case"]["resolved_at"], first)

    def test_a_changed_status_is_recorded(self):
        self.post(self.url + "/update", {"status": "Closed", "priority": "Medium", "resolution": "false positive"})
        notes = [(n["note_text"], n["author"]) for n in self.case()["notes"]]
        self.assertEqual(notes, [("Status: Open -> Closed. Resolution: - -> false positive.", "ana")])
        self.post(self.url + "/update", {"status": "Closed"})
        self.assertEqual(len(self.case()["notes"]), 1)


class RuleChanges(WebCase):
    def test_switching_a_rule_off_leaves_a_trace(self):
        db.ensure_rule_registered("rule_log_cleared", "Audit Log Cleared", "Critical", "T1070.001", "x")
        self.post("/api/rules/rule_log_cleared/toggle", {})
        self.assertFalse(db.is_rule_enabled("rule_log_cleared"))
        log = db.get_recent_logs(1)[0]
        self.assertEqual((log["event_type"], log["user"]), ("SIEM_DetectionChanged", "ana"))
        self.assertIn("rule_log_cleared", log["message"])
        self.assertIn("OFF", log["message"])


if __name__ == "__main__":
    unittest.main()
