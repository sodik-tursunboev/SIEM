"""Storage regression tests. Every test gets its own temporary database."""
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import database as db


class TempDatabase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        path = patch.object(db, "DB_PATH", os.path.join(folder.name, "siem.db"))
        path.start()
        self.addCleanup(path.stop)
        db.init_db()

    def add_log(self, **fields):
        return db.insert_log({"timestamp": "2026-01-01T00:00:00", "source": "Security", "event_id": 4688,
                              "event_type": "ProcessCreated", "user": "bob", "source_ip": "",
                              "host": "PC1", "message": "", **fields})


class LockingTests(TempDatabase):
    def test_a_long_read_does_not_block_storing_events(self):
        self.add_log()
        reader = sqlite3.connect(db.DB_PATH)
        self.addCleanup(reader.close)
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM logs").fetchone()  # e.g. an export in progress
        with patch.object(db.sqlite3, "connect", side_effect=self.impatient(sqlite3.connect)):
            self.add_log()
        self.assertEqual(db.get_stats()["total_logs"], 2)

    @staticmethod
    def impatient(connect):
        return lambda path, **_: connect(path, timeout=0.2)

    def test_a_writer_waits_longer_than_the_default(self):
        conn = db.get_connection()
        self.addCleanup(conn.close)
        self.assertGreaterEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 30000)

    def test_rule_window_lookup_uses_an_index(self):
        plans = []
        real = db.get_connection

        class Spy:
            def __init__(self):
                self.conn = real()

            def execute(self, sql, args=()):
                plans.extend(row[3] for row in self.conn.execute("EXPLAIN QUERY PLAN " + sql, args))
                return self.conn.execute(sql, args)

            def close(self):
                self.conn.close()

        with patch.object(db, "get_connection", Spy):
            db.get_logs_since(5)
            db.get_user_logon_history("bob", 4624, 10)
            db.get_alerts_for_entity("user", "bob", "2026")
            db.get_alerts_for_entity("ip", "192.0.2.1", "2026")
            db.is_username_locked("bob")
            db.is_ip_rate_limited("192.0.2.1")
        self.assertEqual([p for p in plans if p.startswith("SCAN")], [])


if __name__ == "__main__":
    unittest.main()
