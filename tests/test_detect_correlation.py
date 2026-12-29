"""Attack chains: who belongs together, once, and at a constant price."""
import threading
import time
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from flask import Flask

import correlation
import database as db
from detect_support import DetectionTestCase, sign_in


class Chains(DetectionTestCase):
    def alert(self, rule, user="", ip="", minutes_ago=0):
        entry = {"timestamp": (datetime.utcnow() - timedelta(minutes=minutes_ago)).isoformat(), "rule_name": rule,
                 "severity": "High", "description": "d", "log_id": 1, "related_user": user, "related_ip": ip,
                 "mitre_id": None, "mitre_technique": None}
        entry["id"] = db.insert_alert(entry)
        correlation.check_correlation(entry)
        return entry

    def chains(self):
        return sorted((c["entity_type"], c["entity_value"], c["alert_count"]) for c in db.list_chains())

    def test_one_account_in_the_forms_different_logs_use(self):
        for i, name in enumerate(["bob", r"LAB\Bob", "BOB@lab.local"]):
            self.alert(f"rule {i}", name)
        self.assertEqual(self.chains(), [("user", "bob", 3)])
        self.alert("rule 3", r"LAB\bob")
        self.assertEqual(self.chains(), [("user", "bob", 4)])

    def test_similar_names_stay_apart(self):
        for i, name in enumerate(["bob", "bobby", r"bob\alice", "xbob", "bob%", "b_b"]):
            self.alert(f"rule {i}", name)
        self.assertEqual(self.chains(), [])

    def test_names_outside_ascii(self):
        for i, name in enumerate(["Özge", r"LAB\ÖZGE", "özge@lab.local"]):
            self.alert(f"rule {i}", name)
        self.assertEqual([c[2] for c in self.chains()], [3])

    def test_one_address_attacking_several_accounts(self):
        for i in range(3):
            self.alert(f"rule {i}", f"user{i}", "10.0.0.9" if i else "::ffff:10.0.0.9")
        self.assertEqual(self.chains(), [("ip", "10.0.0.9", 3)])

    def test_the_same_alerts_are_not_reported_twice(self):
        for i in range(4):
            self.alert(f"rule {i}", "bob", "10.0.0.9")
        self.assertEqual(self.chains(), [("user", "bob", 4)])

    def test_missing_names_are_not_one_attacker(self):
        for i, (user, ip) in enumerate([("UNKNOWN", ""), ("-", "-"), ("unknown", "127.0.0.1"), ("", "::1"),
                                        ("UNKNOWN", "127.0.0.1"), (None, None), ("-", "127.0.0.1")]):
            self.alert(f"rule {i}", user, ip)
        self.assertEqual(self.chains(), [])
        for i in range(3):
            self.alert(f"rule {i}", "UNKNOWN", "10.0.0.9")
        self.assertEqual(self.chains(), [("ip", "10.0.0.9", 3)])

    def test_window_and_threshold_are_unchanged(self):
        self.alert("rule 0", "bob", minutes_ago=61)
        for rule in ("rule 1", "rule 2", "rule 2", "rule 2"):
            self.alert(rule, "bob")
        self.assertEqual(self.chains(), [])

    def test_two_events_at_once_make_one_chain(self):
        for i in range(2):
            self.alert(f"rule {i}", "bob")
        create = db.create_chain

        def slow(*args):
            time.sleep(0.05)
            return create(*args)

        with patch.object(db, "create_chain", slow):
            threads = [threading.Thread(target=self.alert, args=(f"rule {i}", "bob")) for i in (2, 3, 4)]
            [t.start() for t in threads]
            [t.join() for t in threads]
        self.assertEqual(self.chains(), [("user", "bob", 5)])

    def test_a_flood_of_alerts_does_not_stop_detection(self):
        now = datetime.utcnow().isoformat()
        conn = db.get_connection()
        conn.executemany("INSERT INTO alerts (timestamp, rule_name, severity, description, log_id, related_user, "
                         "related_ip) VALUES (?, 'Brute Force', 'High', 'd', 1, 'bob', '10.0.0.9')", [(now,)] * 20000)
        conn.commit()
        conn.close()
        self.alert("rule 1", "bob", "10.0.0.9")
        start = time.perf_counter()
        self.alert("rule 2", "bob", "10.0.0.9")  # completes the chain: 20,002 alerts are linked
        linking = time.perf_counter() - start
        self.assertLess(linking, 5)  # it was 27.6 s; a slow test machine needs up to twice the usual 2
        self.assertEqual(self.chains(), [("user", "bob", 20002)])
        times = []
        for _ in range(3):
            start = time.perf_counter()
            self.alert("rule 3", "bob", "10.0.0.9")
            times.append(time.perf_counter() - start)
        # An alert after that adds itself and does not link the 20,002 again. Compared with that
        # work, because a time in seconds says more about the machine than about the code.
        self.assertLess(min(times), linking / 2)

    def test_one_case_per_chain(self):
        for i in range(3):
            self.alert(f"rule {i}", "bob")
        app = Flask(__name__)
        app.secret_key = "t"
        app.register_blueprint(correlation.bp)
        clients = [app.test_client(), app.test_client()]
        for i, client in enumerate(clients):
            sign_in(app, client, f"ana{i}")
        create = db.create_case

        def slow(**kwargs):
            time.sleep(0.1)
            return create(**kwargs)

        with patch.object(db, "create_case", slow):
            threads = [threading.Thread(target=c.post, args=("/api/chains/1/create-case",)) for c in clients]
            [t.start() for t in threads]
            [t.join() for t in threads]
        self.assertEqual(len(db.list_cases()), 1)


if __name__ == "__main__":
    unittest.main()
