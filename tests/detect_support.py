"""Shared helpers for the detection tests.

Events are built with the project's own parsers (forwarder XML, local
collector, syslog listener), so a rule only passes when it matches what those
really produce, not a message written to suit the rule.
"""
import contextlib
import io
import os
import tempfile
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch
from xml.sax.saxutils import escape

from flask import session

import auth
import collector
import database as db
import forwarder
import rules
import syslog_listener

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def forwarded(channel, event_id, **fields):
    """One event as forwarder.py would POST it."""
    data = "".join(f'<Data Name="{k}">{escape(v)}</Data>' for k, v in fields.items())
    xml = f'<Event xmlns="{NS}"><EventData>{data}</EventData></Event>'
    event = {"Id": event_id, "RecordId": 1, "TimeCreated": "2026-01-01T12:00:00Z", "Xml": xml}
    with patch.object(forwarder, "_run_powershell_json", return_value=[event]), \
         patch.object(forwarder, "send_event") as send:
        forwarder._poll_channel(channel, channel, "", 0)
    return send.call_args.args[0]


def local_sysmon(event_id, text):
    """One Sysmon event as collector.py parses it from Event Viewer text."""
    formatter = SimpleNamespace(SafeFormatMessage=lambda *_: text)
    with patch.object(collector, "win32evtlogutil", formatter, create=True):
        return collector._parse_sysmon_event(SimpleNamespace(EventID=event_id))


def local_event(event_id, inserts, text, log_type="Security"):
    formatter = SimpleNamespace(SafeFormatMessage=lambda *_: text)
    with patch.object(collector, "win32evtlogutil", formatter, create=True):
        return collector._parse_event(SimpleNamespace(EventID=event_id, StringInserts=inserts), log_type)


def syslog(tag, message, sender="192.0.2.50"):
    return syslog_listener._parse_syslog_line(f"<38>Jan  1 12:00:00 web01 {tag}[123]: {message}", sender)


def process(command_line, image=r"C:\Windows\System32\cmd.exe",
            parent=r"C:\Windows\explorer.exe", user=r"LAB\bob"):
    """Sysmon process creation, through the forwarder."""
    return forwarded("Sysmon", 1, CommandLine=command_line, Image=image, ParentImage=parent, User=user)


def sign_in(app, client, username="ana", role="Analyst"):
    """Logs a new user in the way /login does."""
    db.create_user(username, "x", role)
    with app.test_request_context():
        auth.start_session(db.get_user_by_username(username))
        signed_in = dict(session)
    with client.session_transaction() as s:
        s.update(signed_in)


class DetectionTestCase(unittest.TestCase):
    """Fresh database per test; nothing touches the real data folder."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = patch.object(db, "DB_PATH", os.path.join(self._tmp.name, "siem.db"))
        patcher.start()
        self.addCleanup(patcher.stop)
        db.init_db()

    def feed(self, *events):
        """Stores and evaluates events in order; returns alerts of the last one."""
        alerts = []
        for event in events:
            entry = {"timestamp": datetime.utcnow().isoformat(), **event}
            with contextlib.redirect_stdout(io.StringIO()):
                entry["id"] = db.insert_log(entry)
                alerts = rules.evaluate(entry)
        return alerts

    def names(self, *events):
        return [a["rule_name"] for a in self.feed(*events)]

    def assertFires(self, name, *events):
        names = self.names(*events)
        self.assertTrue(any(name in n for n in names), f"{name!r} not in {names}")

    def assertSilent(self, name, *events):
        names = self.names(*events)
        self.assertFalse(any(name in n for n in names), f"{name!r} unexpectedly in {names}")
