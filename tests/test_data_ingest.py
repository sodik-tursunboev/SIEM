"""Tests of the endpoint remote forwarders post events to."""
import io
import json
import os
import sqlite3
import stat
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

os.environ.setdefault("SIEM_INGEST_KEY", "test-key")  # so that importing creates no key file

from flask import Flask

import database as db
import ingest
from test_data_store import TempDatabase

EVENT = {"source": "Security", "event_id": 4625, "event_type": "FailedLogon", "user": "bob",
         "source_ip": "203.0.113.9", "host": "PC1", "message": "x"}


class IngestTests(TempDatabase):
    def setUp(self):
        super().setUp()
        self.set_key("test-key")
        app = Flask("test")
        app.register_blueprint(ingest.bp)
        self.client = app.test_client()

    def set_key(self, key):
        p = patch.object(ingest, "INGEST_KEY", key)
        p.start()
        self.addCleanup(p.stop)

    def post(self, body, key="test-key", **kwargs):
        data = body if isinstance(body, (str, bytes)) else json.dumps(body)
        return self.client.post("/api/ingest/event", data=data, content_type="application/json",
                                headers={"X-SIEM-Key": key}, **kwargs).status_code

    def test_a_normal_event_is_stored_with_the_address_that_sent_it(self):
        self.assertEqual(self.post({**EVENT, "host": "DC01", "timestamp": "1999-01-01"},
                                   environ_base={"REMOTE_ADDR": "192.0.2.66"}), 200)
        row = db.get_recent_logs(1)[0]
        self.assertEqual((row["host"], row["sender_ip"]), ("DC01", "192.0.2.66"))
        self.assertGreater(row["timestamp"], "2026")  # arrival time, so it can't be moved out of a rule's window
        self.assertEqual(db.search_logs(query="hostname:DC01 AND sender:192.0.2.66")[1], 1)

    def test_an_empty_key_never_opens_the_endpoint(self):
        self.set_key("")
        self.assertEqual(self.post(EVENT, key=""), 401)

    def test_an_empty_key_file_is_replaced(self):
        path = os.path.join(self.folder, "ingest_key.txt")
        open(path, "w").close()
        with patch.object(ingest, "KEY_FILE", path), patch.dict(os.environ), redirect_stdout(io.StringIO()):
            os.environ.pop("SIEM_INGEST_KEY", None)
            key = ingest._load_or_create_key()
            self.assertEqual(len(key), 32)
            self.assertEqual(ingest._load_or_create_key(), key)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_the_key_file_is_private(self):
        path = os.path.join(self.folder, "ingest_key.txt")
        with patch.object(ingest, "KEY_FILE", path), patch.dict(os.environ), redirect_stdout(io.StringIO()):
            os.environ.pop("SIEM_INGEST_KEY", None)
            ingest._load_or_create_key()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_malformed_events_are_refused_and_not_stored(self):
        bad = ["[1]", '"text"', "{", {**EVENT, "event_id": None}, {**EVENT, "event_id": 10 ** 30},
               json.dumps(EVENT).replace("4625", "1e999"), {**EVENT, "event_id": -1}, {**EVENT, "host": None},
               {**EVENT, "event_type": ""}, {**EVENT, "user": {"a": 1}}, {**EVENT, "event_id": 4688, "message": 5}]
        for body in bad:
            self.assertEqual(self.post(body), 400, body)
        self.assertEqual(db.get_recent_logs(), [])

    def test_optional_fields_may_be_null(self):
        self.assertEqual(self.post({**EVENT, "user": None, "message": None}), 200)

    def test_long_and_odd_text(self):
        self.assertEqual(self.post({**EVENT, "message": "a" * 60000, "host": "h" * 5000}), 200)
        row = db.get_recent_logs(1)[0]
        self.assertEqual((len(row["message"]), len(row["host"])), (8192, 256))
        self.assertEqual(self.post({**EVENT, "message": "half \ud83d and nul \0 mimikatz"}), 200)
        self.assertEqual(db.search_logs(query="message:*mimikatz*")[1], 1)
        self.assertEqual(self.post({**EVENT, "message": "a" * 200000}), 413)

    def test_a_forwarder_cannot_report_attacks_on_the_siem_itself(self):
        for fake in ({"event_id": 9001}, {"source": "SIEM"}, {"source": " siem "}):
            self.assertEqual(self.post({**EVENT, **fake}), 400)

    def test_a_locked_database_asks_the_forwarder_to_retry(self):
        with patch.object(db, "insert_log", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.post(EVENT), 503)

    def test_an_older_database_gets_the_new_column(self):
        conn = db.get_connection()
        conn.execute("DROP TABLE logs")
        conn.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, timestamp TEXT, source TEXT, event_id INTEGER, "
                     "event_type TEXT, user TEXT, source_ip TEXT, host TEXT, message TEXT)")
        conn.execute("INSERT INTO logs (timestamp, host) VALUES ('2026-01-01', 'OLD')")
        conn.commit()
        conn.close()
        db.init_db()
        self.assertEqual(self.post(EVENT), 200)
        self.assertEqual([r["sender_ip"] for r in db.get_recent_logs()], ["127.0.0.1", None])


if __name__ == "__main__":
    unittest.main()
