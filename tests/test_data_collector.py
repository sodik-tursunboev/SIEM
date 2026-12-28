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

    def test_a_localized_windows_error_does_not_end_the_collector(self):
        def broken(server, name, last, flags):
            raise OSError("\u041e\u0442\u043a\u0430\u0437\u0430\u043d\u043e \u0432 \u0434\u043e\u0441\u0442\u0443\u043f\u0435")

        self.use(FakeEventLog(Security=[], System=[]))
        self.patch(collector, "_poll_log", broken)
        self.output = console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")  # output sent to a file
        self.run_collector()
        console.flush()
        self.assertIn(b"poll error", console.buffer.getvalue())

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


def inserts(length, **values):
    out = ["-"] * length
    for position, value in values.items():
        out[int(position[1:])] = value
    return out


NEW_SID, ADMINS, USERS = "S-1-5-21-1-2-3-1013", "S-1-5-32-544", "S-1-5-32-545"


class FieldTests(CollectorCase):
    """Field positions are from Microsoft's published event schemas."""

    def parse(self, event_id, values):
        return collector._parse_event(record(1, event_id, values), "Security")

    def evaluate(self, event_id, values):
        entry, alerts = collector.save_event(**self.parse(event_id, values))
        return entry, {a["rule_name"]: a for a in alerts}

    def test_the_client_cannot_choose_the_source_address(self):
        event = self.parse(4625, failed_logon("198.51.100.1", "203.0.113.9", workstation="198.51.100.2"))
        self.assertEqual((event["user"], event["source_ip"]), ("198.51.100.1", "203.0.113.9"))
        self.assertEqual(self.parse(4625, failed_logon("bob", "-", workstation="198.51.100.2"))["source_ip"], "")

    def test_mapped_and_ipv6_addresses(self):
        self.assertEqual(self.parse(4769, inserts(10, _6="::ffff:203.0.113.9"))["source_ip"], "203.0.113.9")
        self.assertEqual(self.parse(4624, inserts(21, _18="2001:db8::5"))["source_ip"], "2001:db8::5")

    def test_the_command_line_is_visible_to_the_rules(self):
        self.message = "A new process has been created. " + "x" * 600  # what precedes it in the rendered text
        for padding in (0, 600, 7000):
            command = "cmd.exe /c rem " + "a" * padding + " & vssadmin delete shadows /all"
            event, alerts = self.evaluate(4688, inserts(15, _1="bob", _5=r"C:\Windows\System32\cmd.exe", _8=command))
            self.assertIn("Shadow Copy / Backup Deletion", alerts, padding)
            self.assertEqual(event["user"], "bob")
        self.assertLess(len(self.parse(4688, inserts(15, _8="a" * 40000))["message"]), 9000)

    def test_the_parent_process_is_kept(self):
        event = self.parse(4688, inserts(15, _13=r"C:\Office\WINWORD.EXE", _8="a" * 9000))
        self.assertIn("ParentProcessName=C:\\Office\\WINWORD.EXE | ", event["message"])
        self.message = "Image: C:\\cmd.exe\r\nCommandLine: " + "a" * 600 + "\r\nParentImage: C:\\Office\\WINWORD.EXE"
        event = collector._parse_sysmon_event(record(1, 1))
        self.assertIn("| ParentImage: C:\\Office\\WINWORD.EXE |", event["message"])

    def test_weak_kerberos_encryption_survives_the_cap(self):
        self.message = "x" * 600
        for _ in range(3):
            _, alerts = self.evaluate(4769, inserts(10, _0="bob@LAB", _2="svc", _5="0x17"))
        self.assertIn("Kerberoasting", alerts)

    def test_a_new_local_admin_is_critical(self):
        for prefix, suffix in (("", ""), ("%{", "}")):
            self.evaluate(4720, inserts(10, _0="eve", _2=prefix + NEW_SID + suffix, _4="helpdesk"))
            entry, alerts = self.evaluate(4732, inserts(10, _1=prefix + NEW_SID + suffix, _2="Administrators",
                                                        _4=prefix + ADMINS + suffix, _6="helpdesk"))
            self.assertEqual(entry["user"], "eve")
            self.assertEqual(alerts["Privilege Escalation - Admin Group Change"]["severity"], "Critical")

    def test_an_ordinary_new_account_is_not_critical(self):
        # Windows adds every new local account to Users.
        self.evaluate(4720, inserts(10, _0="eve", _2=NEW_SID, _4="helpdesk"))
        entry, alerts = self.evaluate(4732, inserts(10, _1=NEW_SID, _2="Users", _4=USERS, _6="helpdesk"))
        self.assertEqual(entry["user"], NEW_SID)
        self.assertNotIn("Critical", [a["severity"] for a in alerts.values()])

    def test_domain_member_name(self):
        event = self.parse(4732, inserts(10, _0="CN=Ann Lee,CN=Users,DC=lab", _1=NEW_SID, _4=ADMINS))
        self.assertEqual(event["user"], "Ann Lee")

    def test_sysmon_fields_are_read_from_their_own_line(self):
        self.message = ("Process Create:\r\nRuleName: -\r\nImage: C:\\tools\\x.exe\r\n"
                        "Description: CommandLine: notepad.exe\r\nCompany: \r\nOriginalFileName: x.exe\r\n"
                        "CommandLine: x.exe User: nobody sekurlsa\r\nUser: LAB\\eve\r\nParentUser: LAB\\ann")
        event = collector._parse_sysmon_event(record(1, 1))
        self.assertEqual(event["user"], "LAB\\eve")
        self.assertIn("sekurlsa", event["message"])
        self.assertEqual(collector._extract_sysmon_field(self.message, "Company"), "")


class ConsoleTests(unittest.TestCase):
    def test_event_text_cannot_drive_the_terminal_or_break_a_narrow_console(self):
        raw = io.BytesIO()
        console = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
        with redirect_stdout(console):
            collector.say("user=\x1b]0;owned\x07 \u0141ukasz \u202egpj.exe")
        self.assertEqual(raw.getvalue().strip(), b"user=\\x1b]0;owned\\x07 ?ukasz \\u202egpj.exe")


if __name__ == "__main__":
    unittest.main()
