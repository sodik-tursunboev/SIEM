"""BAS endpoints: who may call them, what they accept, and that a finished
result can't be rewritten."""
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask

import bas
import database as db
import ingest
from detect_support import DetectionTestCase


class BasEndpoints(DetectionTestCase):
    BODY = {"technique_id": "T1490", "atomic_test_name": "x", "host": "vm1"}

    def setUp(self):
        super().setUp()
        app = Flask(__name__)
        app.secret_key = "t"
        app.register_blueprint(bas.bp)
        self.client = app.test_client()
        p = patch.object(ingest, "INGEST_KEY", "k" * 32)
        p.start()
        self.addCleanup(p.stop)

    def post(self, path, key="k" * 32, **kwargs):
        headers = {} if key is None else {"X-SIEM-Key": key}
        return self.client.post(path, headers=headers, **kwargs)

    def test_key_is_required_and_an_empty_one_never_matches(self):
        for key in (None, "", "wrong", "k" * 31, "k" * 32 + "\u00e9"):
            self.assertEqual(self.post("/api/bas/test-run/start", key, json=self.BODY).status_code, 401)
        with patch.object(ingest, "INGEST_KEY", ""):
            self.assertEqual(self.post("/api/bas/test-run/start", "", json=self.BODY).status_code, 401)
        self.assertEqual(self.post("/api/bas/test-run/start", json=self.BODY).status_code, 200)

    def test_malformed_bodies_are_a_400(self):
        for body in ([1], "x", {**self.BODY, "host": {"a": 1}}, {**self.BODY, "technique_id": ["T1"]},
                     {**self.BODY, "technique_id": "x" * 5000}):
            with self.subTest(body=str(body)[:60]):
                self.assertEqual(self.post("/api/bas/test-run/start", json=body).status_code, 400)

    def test_a_scored_run_cannot_be_ended_again(self):
        run = self.post("/api/bas/test-run/start", json=self.BODY).get_json()["run_id"]
        self.assertEqual(self.post(f"/api/bas/test-run/{run}/end").status_code, 200)
        conn = db.get_connection()
        conn.execute("UPDATE bas_test_runs SET status = 'Missed', ended_at = '2026-01-01T00:00:00'")
        conn.commit()
        conn.close()
        # A later, unrelated alert must not turn the miss into a detection.
        response = self.post(f"/api/bas/test-run/{run}/end")
        self.assertEqual(response.get_json()["run"]["status"], "Missed")
        self.assertEqual(db.list_bas_test_runs()[0]["ended_at"], "2026-01-01T00:00:00")
        self.assertEqual(self.post("/api/bas/test-run/999/end").status_code, 404)


class RunnerScript(unittest.TestCase):
    """PowerShell is not available here: these only read the script."""
    TEXT = (Path(bas.__file__).parent / "bas_runner.ps1").read_text(encoding="utf-8")

    def test_reports_the_host_name_the_forwarder_uses(self):
        # COMPUTERNAME is upper case and cut to 15 characters; the forwarder
        # sends the DNS host name, and scoring compares the two.
        self.assertTrue("$Hostname = [System.Net.Dns]::GetHostName()" in self.TEXT)

    def test_asks_before_running_attacks_and_cleans_up_after_an_interruption(self):
        ask, run = self.TEXT.find("Read-Host"), self.TEXT.find("foreach ($test in $TestPlan)")
        self.assertTrue(0 < ask < run)
        self.assertTrue(run < self.TEXT.find("} finally {") < self.TEXT.find("-Cleanup -ErrorAction"))

    def test_the_server_only_supplies_a_run_number(self):
        self.assertTrue("[int]$resp.run_id" in self.TEXT)
        self.assertIsNone(re.search(r"Invoke-Expression|\biex\b", self.TEXT, re.I))


if __name__ == "__main__":
    unittest.main()
