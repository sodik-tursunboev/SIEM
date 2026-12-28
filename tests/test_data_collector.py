"""Local Windows collector tests against a fake event log (no Windows needed)."""
import io
import sqlite3
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import collector
import database as db
import rules
from test_data_store import TempDatabase


def record(number, event_id=4625, inserts=(), source="Microsoft-Windows-Security-Auditing"):
    return SimpleNamespace(RecordNumber=number, EventID=event_id, StringInserts=list(inserts), SourceName=source)


def failed_logon(user, ip, workstation="WS1"):
    values = [""] * 21
    values[5], values[13], values[19] = user, workstation, ip
    return values


class FakeEventLog:
    """The part of pywin32's win32evtlog the collector uses."""
    EVENTLOG_FORWARDS_READ = EVENTLOG_SEQUENTIAL_READ = 0

    def __init__(self, unreadable=(), **logs):
        self.logs, self.unreadable = logs, unreadable

    def OpenEventLog(self, server, name):
        if name in self.unreadable:
            raise OSError("Access is denied.")
        return {"records": self.logs.get(name, []), "read": False}

    def GetNumberOfEventLogRecords(self, handle):
        return len(handle["records"])

    def GetOldestEventLogRecord(self, handle):
        return handle["records"][0].RecordNumber if handle["records"] else 0

    def ReadEventLog(self, handle, flags, offset):
        if handle["read"]:
            return []
        handle["read"] = True
        return handle["records"]

    def CloseEventLog(self, handle):
        pass


class CollectorCase(TempDatabase):
    def setUp(self):
        super().setUp()
        self.message = ""
        formatter = SimpleNamespace(SafeFormatMessage=lambda *_: self.message)
        self.patch(collector, "win32evtlogutil", formatter)
        self.output = io.StringIO()

    def patch(self, target, name, value):
        p = patch.object(target, name, value, create=True)
        p.start()
        self.addCleanup(p.stop)

    def use(self, log):
        self.patch(collector, "win32evtlog", log)
        return log

    def poll(self, last=0, name="Security"):
        with redirect_stdout(self.output):
            return collector._poll_log("localhost", name, last, 0)

    def stored(self, column="user"):
        return [row[column] for row in reversed(db.get_recent_logs(100))]


class PollingTests(CollectorCase):
    def test_one_bad_record_does_not_stop_the_rest(self):
        self.use(FakeEventLog(Security=[
            record(1, inserts=failed_logon("ann", "")),
            record(2, inserts=[None] * 21),
            record(3, inserts=failed_logon("half\ud800pair", "")),
            record(4, inserts=failed_logon("bob", "")),
        ]))
        self.assertEqual(self.poll(), 4)
        self.assertEqual(self.stored(), ["ann", "half\\ud800pair", "bob"])
        self.assertIn("Skipped Security record 2", self.output.getvalue())

    def test_a_failing_rule_does_not_stop_collection(self):
        self.use(FakeEventLog(Security=[record(1, inserts=failed_logon("ann", "")),
                                        record(2, inserts=failed_logon("bob", ""))]))
        with patch.object(rules, "evaluate", side_effect=RuntimeError("broken rule")):
            self.assertEqual(self.poll(), 2)
        self.assertEqual(self.stored(), ["ann", "bob"])
        self.assertIn("DETECTION ERROR", self.output.getvalue())

    def test_a_database_error_is_retried_without_loss_or_repeats(self):
        self.use(FakeEventLog(Security=[record(n, inserts=failed_logon(f"user{n}", "")) for n in (1, 2, 3)]))
        real, calls = db.insert_log, []

        def locked_once(entry):
            calls.append(entry)
            if len(calls) == 2:
                raise sqlite3.OperationalError("database is locked")
            return real(entry)

        with patch.object(db, "insert_log", locked_once):
            last = self.poll()
            self.assertEqual(last, 1)
            self.assertEqual(self.poll(last), 3)
        self.assertEqual(self.stored(), ["user1", "user2", "user3"])

    def run_collector(self, polls=2):
        self.patch(collector, "IS_WINDOWS", True)
        naps = iter([None] * (polls - 1) + [KeyboardInterrupt])

        def nap(_):
            step = next(naps)
            if step:
                raise step

        with patch.object(collector.time, "sleep", nap), redirect_stdout(self.output):
            with self.assertRaises(KeyboardInterrupt):
                collector.collect_windows_events()

    def test_an_unreadable_security_log_is_reported_and_the_rest_collected(self):
        log = self.use(FakeEventLog(unreadable=["Security", collector.SYSMON_LOG_CHANNEL], System=[record(1)]))
        real = collector._poll_log
        log.logs["System"] = []

        def poll(*args):
            log.logs["System"] = [record(1, 7045, ["Backup", "C:\\backup.exe", "", "", "LocalSystem"])]
            return real(*args)

        with patch.object(collector, "_poll_log", poll):
            self.run_collector()
        self.assertEqual(self.stored("event_type"), ["ServiceInstalled"])
        self.assertIn("NOT collecting the 'Security' log", self.output.getvalue())

    def test_a_poll_error_does_not_end_the_collector(self):
        self.use(FakeEventLog(unreadable=[collector.SYSMON_LOG_CHANNEL]))
        calls = []

        def broken(server, name, last, flags):
            calls.append(name)
            raise OSError("The RPC server is unavailable.")

        with patch.object(collector, "_poll_log", broken):
            self.run_collector()
        self.assertEqual(calls, ["Security", "System"] * 2)

    def test_application_log_events_are_not_taken_for_sysmon(self):
        # What OpenEventLog hands back for a log name it does not know.
        self.use(FakeEventLog(**{collector.SYSMON_LOG_CHANNEL: [
            record(1, 8, source="EventCreate"), record(2, 8, source="Microsoft-Windows-Sysmon")]}))
        with redirect_stdout(self.output):
            self.assertEqual(collector._poll_sysmon_log("localhost", 0, 0), 2)
        self.assertEqual(self.stored("event_type"), ["Sysmon_CreateRemoteThread"])


class ConsoleTests(unittest.TestCase):
    def test_event_text_cannot_drive_the_terminal_or_break_a_narrow_console(self):
        raw = io.BytesIO()
        console = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
        with redirect_stdout(console):
            collector.say("user=\x1b]0;owned\x07 \u0141ukasz \u202egpj.exe")
        self.assertEqual(raw.getvalue().strip(), b"user=\\x1b]0;owned\\x07 ?ukasz \\u202egpj.exe")


if __name__ == "__main__":
    unittest.main()
