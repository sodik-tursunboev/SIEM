"""Syslog listener tests, over loopback only."""
import io
import os
import socket
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import database as db
import syslog_listener as syslog
from test_data_store import TempDatabase

SUDO = "<38>Dec 28 10:00:00 web1 sudo: eve : COMMAND=/usr/bin/env A={} curl http://192.0.2.1"


class SyslogTests(TempDatabase):
    def save(self, line, sender="192.0.2.66"):
        out = io.StringIO()
        with redirect_stdout(out):
            syslog._save_syslog_event(syslog._parse_syslog_line(line, sender))
        return db.get_recent_logs(1)[0], out.getvalue()

    def test_the_real_sender_is_stored(self):
        row, _ = self.save("<38>Dec 28 10:00:00 DC01 app: login from 203.0.113.9")
        self.assertEqual((row["host"], row["source_ip"], row["sender_ip"]), ("DC01", "203.0.113.9", "192.0.2.66"))

    def test_one_datagram_cannot_store_an_endless_name(self):
        row, _ = self.save(f"<38>Dec 28 10:00:00 {'h' * 20000} {'t' * 20000}: user={'u' * 20000}")
        self.assertEqual([len(row[c]) for c in ("host", "event_type", "user")], [256, 100, 256])

    def test_padding_does_not_hide_a_sudo_command(self):
        self.save(SUDO.format("a" * 2000))
        self.assertIn("Suspicious Sudo Command", [a["rule_name"] for a in db.get_recent_alerts()])

    def test_a_line_cannot_send_escape_sequences_to_the_console(self):
        _, printed = self.save("<38>Dec 28 10:00:00 h app: \x1b]52;c;ZXZpbA==\x07\x1b[2J")
        self.assertNotIn("\x1b", printed)
        self.assertNotIn("\x07", printed)

    def test_listener_survives_junk(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        bound, finished = [], []
        save = syslog._save_syslog_event

        def finish(parsed):  # stored is not finished: the rules run after that, on the same database
            save(parsed)
            finished.append(parsed)

        class Socket(socket.socket):
            def bind(self, address):
                bound.append(address)
                super().bind(address)

        with patch.dict(os.environ, SIEM_SYSLOG_BIND="127.0.0.1"), patch.object(syslog.socket, "socket", Socket), \
                patch.object(syslog, "_save_syslog_event", finish), redirect_stdout(io.StringIO()):
            syslog.start_syslog_listener_thread(port)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                deadline = time.time() + 10
                while not bound and time.time() < deadline:
                    time.sleep(0.02)
                for data in (b"", b"\xff\x00\xfe", b"<" + b"9" * 9000, b"\n" * 100, b"x" * 60000,
                             b"<38>Dec 28 10:00:00 web1 app: still here"):
                    sender.sendto(data, ("127.0.0.1", port))
                while time.time() < deadline and not any("still here" in str(f) for f in finished):
                    time.sleep(0.05)
            self.assertEqual(db.search_logs(query='message:"still here"')[1], 1)
        self.assertEqual(bound, [("127.0.0.1", port)])


if __name__ == "__main__":
    unittest.main()
