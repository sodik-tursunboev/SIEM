"""Remote forwarder tests against a fake Windows event log and a fake SIEM.

The PowerShell itself is not run here: FakeWindowsLog answers the query the
way Get-WinEvent is documented to. It needs a check on a real Windows machine."""
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch
from xml.sax.saxutils import escape

import forwarder

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def xml(body="", **fields):
    data = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in fields.items())
    return f'<Event xmlns="{NS}"><EventData>{data}</EventData>{body}</Event>'


class FakeWindowsLog:
    def __init__(self):
        self.events, self.next_id = [], 1

    def add(self, event_id=4625, at="2026-12-28T10:00:00.0000000+00:00", text=None, **fields):
        self.events.append({"RecordId": self.next_id, "Id": event_id, "TimeCreated": at,
                            "Xml": text or xml(**{k: escape(v) for k, v in fields.items()})})
        self.next_id += 1

    def query(self, command):
        last = re.search(r"\$last=(\d+)", command)
        found = self.events
        if last and int(last.group(1)):
            last = int(last.group(1))
            if self.events and self.events[-1]["RecordId"] < last:
                last = 0
            found = [e for e in found if e["RecordId"] > last]
        else:
            start = re.search(r"StartTime='([^']*)'", command).group(1)
            found = [e for e in found if e["TimeCreated"] >= start]
        if "-Oldest" not in command:
            return found[::-1]
        return found[:int(re.search(r"-MaxEvents (\d+) \|", command).group(1))]


class ForwarderCase(unittest.TestCase):
    channel = ("Security", "Security")

    def setUp(self):
        self.log, self.sent, self.answers = FakeWindowsLog(), [], []
        self.state = ("2026-12-28T00:00:00", 0)
        self.output = io.StringIO()
        for target, name, value in ((forwarder, "SIEM_URL", "http://192.0.2.10:5000"),
                                    (forwarder, "_run_powershell_json", self.log.query),
                                    (forwarder.requests, "post", self.answer)):
            p = patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def answer(self, url, json, **kwargs):
        status = self.answers.pop(0) if self.answers else 200
        if status is None:
            raise forwarder.requests.ConnectionError("refused")
        if status == 200:
            self.sent.append(json)
        return SimpleNamespace(status_code=status, text="", json=lambda: {"log_id": 1, "alerts_triggered": 0})

    def poll(self):
        with redirect_stdout(self.output):
            self.state = forwarder._poll_channel(*self.channel, *self.state)

    def users(self):
        return [e["user"] for e in self.sent]


class DeliveryTests(ForwarderCase):
    def test_events_wait_while_the_siem_is_down(self):
        for user in ("ann", "bob", "eve"):
            self.log.add(TargetUserName=user)
        for self.answers in ([200, None], [503], [401], [302]):
            self.poll()
        self.assertEqual(self.users(), ["ann"])
        self.poll()
        self.assertEqual(self.users(), ["ann", "bob", "eve"])
        self.poll()
        self.assertEqual(len(self.sent), 3)

    def run_program(self, polls=1, **values):
        """main() for some polls, as after a start of the program."""
        polls = iter(range(polls - 1))
        with patch.object(forwarder, "INGEST_KEY", "k"), patch.object(forwarder, "check_connectivity", lambda: True), \
                patch.object(forwarder, "LOG_SOURCES", [self.channel]), \
                patch.object(forwarder.time, "sleep", lambda _: next(polls)), redirect_stdout(self.output):
            with self.assertRaises(StopIteration):
                forwarder.main()

    def test_what_happens_while_it_is_stopped_is_sent_at_the_next_start(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(forwarder, "STATE_FILE", os.path.join(folder, "state.json")):
            self.run_program()  # the first start begins now: nothing older is sent
            later = "2099-01-01T10:00:00.0000000+00:00"
            self.log.add(at=later, TargetUserName="running")
            self.run_program()
            self.log.add(at=later, TargetUserName="stopped")  # nobody is watching
            self.run_program()
            self.run_program()  # and not a second time
        self.assertEqual([e["user"] for e in self.sent], ["running", "stopped"])

    def test_the_state_file_cannot_change_the_command(self):
        good = "2026-12-28T10:00:00.0000000+00:00"
        for bad in ("", "{", "[]", '{"Security": 5}', '{"Security": ["%s", -1]}' % good,
                    '{"Security": ["%s", true]}' % good, '{"Security": ["%s", "7"]}' % good,
                    '{"Security": ["2026-12-28T10:00:00\'}; calc; @{x=\'", 0]}', '{"Security": [null, 1]}'):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as folder, redirect_stdout(self.output), \
                    patch.object(forwarder, "STATE_FILE", os.path.join(folder, "state.json")):
                with open(forwarder.STATE_FILE, "w") as f:
                    f.write(bad)
                start, record = forwarder._load_state()["Security"]
                self.assertEqual((start[:2], record), ("20", 0))
                self.assertNotIn("calc", start)
                self.assertGreater(start, "2026-12-28T10:00:01")
                forwarder._save_state({"Security": (good, 7)})
                self.assertEqual(forwarder._load_state()["Security"], (good, 7))

    def test_an_event_the_siem_refuses_does_not_hold_up_the_rest(self):
        for user in ("ann", "bob", "eve"):
            self.log.add(TargetUserName=user)
        self.answers = [400, 500]
        self.poll()
        self.assertEqual(self.users(), ["eve"])

    def test_a_clock_set_back_does_not_blind_it(self):
        self.log.add(TargetUserName="ann")
        self.poll()
        self.log.add(TargetUserName="eve", at="2020-01-01T00:00:00.0000000+00:00")
        self.poll()
        self.assertEqual(self.users(), ["ann", "eve"])

    def test_a_deleted_log_is_read_from_its_start(self):
        for _ in range(5):
            self.log.add(TargetUserName="ann")
        self.poll()
        self.log.events, self.log.next_id = [], 1
        self.log.add(TargetUserName="eve", at="2026-12-28T11:00:00.0000000+00:00")
        self.poll()
        self.poll()
        self.assertEqual(self.users()[5:], ["eve"])
        self.assertIn("deleted", self.output.getvalue())

    def test_overwritten_events_are_reported(self):
        self.log.add(TargetUserName="ann")
        self.poll()
        self.log.next_id = 8
        self.log.add(TargetUserName="eve", at="2026-12-28T11:00:00.0000000+00:00")
        self.poll()
        self.assertIn("LOST 6 events", self.output.getvalue())

    def test_a_backlog_is_sent_in_batches_oldest_first(self):
        for n in range(5):
            self.log.add(TargetUserName=str(n))
        with patch.object(forwarder, "BATCH_SIZE", 2, create=True):
            self.poll()
            self.assertEqual(self.users(), ["0", "1"])
            self.poll()
            self.poll()
        self.assertEqual(self.users(), ["0", "1", "2", "3", "4"])

    def test_late_events_say_when_they_happened(self):
        self.log.add(TargetUserName="ann", at="2026-12-28T10:00:00.1234567+00:00")
        now = forwarder.datetime.now().astimezone().isoformat()
        self.log.add(TargetUserName="bob", at=now)
        self.poll()
        self.assertTrue(self.sent[0]["message"].startswith("EventTime=2026-12-28T10:00:00.1234567+00:00 | "))
        self.assertNotIn("EventTime", self.sent[1]["message"])

    def test_an_unprintable_user_name_does_not_end_it(self):
        self.log.add(TargetUserName="\u0416")
        self.log.add(TargetUserName="eve")
        self.output = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")  # output sent to a file
        self.poll()
        self.assertEqual(self.users(), ["\u0416", "eve"])

    @unittest.skipIf(os.name == "nt", "stands in for powershell.exe with a script")
    def test_a_name_outside_ascii_survives_the_console_code_page(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.log.add(TargetUserName="m\u00fcller")
        fake = os.path.join(folder.name, "powershell")
        with open(fake, "w", encoding="utf-8") as f:
            f.write(f"#!{sys.executable}\nimport base64, sys\nout = {json.dumps(self.log.events, ensure_ascii=False)!r}\n"
                    "data = base64.b64encode(out.encode()) if 'ToBase64String' in sys.argv[-1] else out.encode('cp850')\n"
                    "sys.stdout.buffer.write(data)\n")
        os.chmod(fake, stat.S_IRWXU)
        with patch.dict(os.environ, PATH=folder.name), \
                patch.object(forwarder, "_run_powershell_json", REAL_RUN):
            self.poll()
        self.assertEqual(self.users(), ["m\u00fcller"])

    def test_an_unreadable_log_is_reported_once(self):
        answer = subprocess.CompletedProcess([], 0, b"", b"Attempted to perform an unauthorized operation.\r\n")
        with patch.object(forwarder, "_run_powershell_json", REAL_RUN), \
                patch.object(forwarder.subprocess, "run", return_value=answer):
            self.poll()
            self.poll()
        self.assertEqual(self.output.getvalue().count("unauthorized operation"), 1)


REAL_RUN = forwarder._run_powershell_json
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


class ContentTests(ForwarderCase):
    def forward(self, event_id, text=None, **fields):
        self.log.add(event_id, text=text, **fields)
        before = len(self.sent)
        self.poll()
        self.assertLessEqual(len(self.sent) - before, 1)
        return self.sent[before] if len(self.sent) > before else None

    def test_a_control_character_does_not_empty_the_event(self):
        for character in ("\x01", "&#x1;", "&#27;", "&#xD800;", "&#65535;", "\ufffe"):
            event = self.forward(4688, text=xml(SubjectUserName="eve", CommandLine=f"mimikatz &gt; {character}"))
            self.assertEqual(event["user"], "eve")
            self.assertIn("CommandLine=mimikatz >", event["message"])

    def test_words_in_a_command_cannot_hide_it(self):
        event = self.forward(4688, CommandLine='powershell -c "mimikatz # Get-WinEvent -FilterHashtable"')
        self.assertIn("mimikatz", event["message"])

    @patch.object(forwarder, "_powershell_path", lambda: POWERSHELL, create=True)
    def test_the_forwarders_own_polls_are_still_filtered(self):
        for last in (0, 4711):
            for channel in ("Security", "Microsoft-Windows-Sysmon/Operational"):
                command = forwarder._poll_command(channel, "2026-12-28T10:00:00.123456+01:00", last)
                own = subprocess.list2cmdline(forwarder._powershell_args(command))
                for image in (POWERSHELL, POWERSHELL.replace("System32", "SysWOW64")):
                    self.assertIsNone(self.forward(4688, NewProcessName=image, CommandLine=own))
                for image, line in ((POWERSHELL, own[:-1] + '; mimikatz"'),
                                    (POWERSHELL, own.replace(f"$last={last};", "$last=" + "9" * 5000 + "; mimikatz;")),
                                    (r"C:\Temp\powershell.exe", own)):
                    self.assertIsNotNone(self.forward(4688, NewProcessName=image, CommandLine=line))

    def test_a_huge_user_name_does_not_get_the_event_refused(self):
        self.assertEqual(len(self.forward(4625, TargetUserName="\u4e00" * 32000)["user"]), 256)

    def test_a_file_name_or_port_cannot_hide_an_event(self):
        self.channel = ("Sysmon", "Microsoft-Windows-Sysmon/Operational")
        self.assertIsNone(self.forward(11, TargetFilename=r"C:\Temp\__PSScriptPolicyTest_abcdefgh.ijk.ps1"))
        self.assertIsNotNone(self.forward(11, TargetFilename=r"C:\Temp\__PSScriptPolicyTest_\evil.exe"))
        python = r"C:\Python\python.exe"
        self.assertIsNone(self.forward(3, Image=python, DestinationIp="192.0.2.10", DestinationPort="5000"))
        self.assertIsNotNone(self.forward(3, Image=python, DestinationIp="203.0.113.9", DestinationPort="5000"))

    def test_padding_does_not_hide_a_command(self):
        event = self.forward(4688, CommandLine="cmd /c rem " + "a" * 7000 + " & vssadmin delete shadows")
        self.assertIn("vssadmin delete shadows", event["message"])
        self.assertLessEqual(len(self.forward(4688, CommandLine="a" * 40000)["message"]), 8192)

    def test_a_native_process_event_names_its_parent(self):
        event = self.forward(4688, NewProcessName=r"C:\Windows\System32\cmd.exe", CommandLine="a" * 9000,
                             ParentProcessName=r"C:\Program Files\Microsoft Office\WINWORD.EXE")
        self.assertIn("WINWORD.EXE", event["message"])

    def test_a_service_reports_what_it_runs(self):
        self.channel = ("System", "System")
        event = self.forward(7045, ServiceName="Updater", ImagePath="cmd.exe /c powershell -enc AAAA")
        self.assertIn("powershell -enc", event["message"])

    def test_system_events_are_not_labelled_as_sysmon(self):
        self.channel = ("System", "System")
        self.assertIsNone(self.forward(8))
        self.channel = ("Sysmon", "Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(self.forward(8)["event_type"], "SysmonCreateRemoteThread")

    def test_group_changes_name_the_member(self):
        sid = "S-1-5-21-1-2-3-1013"
        self.assertEqual(self.forward(4720, TargetUserName="eve", TargetSid=sid)["user"], "eve")
        group = dict(MemberName="-", MemberSid=sid, SubjectUserName="helpdesk")
        event = self.forward(4732, TargetUserName="Administrators", TargetSid="S-1-5-32-544", **group)
        self.assertEqual(event["user"], "eve")
        self.assertIn("MemberName=eve", event["message"])
        self.assertEqual(self.forward(4732, TargetUserName="Users", TargetSid="S-1-5-32-545", **group)["user"], sid)
        self.assertEqual(self.forward(4732, TargetUserName="Administrators", TargetSid="S-1-5-32-544",
                                      MemberName="CN=Ann Lee,CN=Users,DC=lab", MemberSid=sid)["user"], "Ann Lee")

    def test_a_cleared_log_names_who_did_it(self):
        body = ('<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
                "<SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>eve</SubjectUserName>"
                "</LogFileCleared></UserData>")
        event = self.forward(1102, text=xml(body).replace("<EventData></EventData>", ""))
        self.assertEqual(event["user"], "eve")

    def test_mapped_address(self):
        self.assertEqual(self.forward(4769, IpAddress="::ffff:203.0.113.9")["source_ip"], "203.0.113.9")


if __name__ == "__main__":
    unittest.main()
