"""Reads the real Windows event log. The other tests use recorded text, which cannot show that
PowerShell and pywin32 accept what this app sends them. Skipped anywhere but on Windows."""

import os
import platform
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest import mock

WINDOWS = platform.system() == "Windows"


@unittest.skipUnless(WINDOWS, "needs a Windows event log")
class ForwarderOnWindows(unittest.TestCase):
    def setUp(self):
        import forwarder
        self.forwarder = forwarder
        self.start = (datetime.now() - timedelta(days=30)).isoformat()

    def poll(self, last=0, channel="System"):
        return self.forwarder._run_powershell_json(self.forwarder._poll_command(channel, self.start, last))

    def test_reads_by_time_then_by_record_number(self):
        first = self.poll()
        self.assertTrue(first, "no event in the System log of the last 30 days")
        numbers = [e["RecordId"] for e in first]
        self.assertEqual(numbers, sorted(numbers))
        self.assertLessEqual(len(first), self.forwarder.BATCH_SIZE)
        middle = numbers[len(numbers) // 2]
        later = self.poll(middle)
        self.assertTrue(later)
        self.assertGreater(later[0]["RecordId"], middle)

    def test_a_restarted_log_is_read_from_its_start(self):
        oldest = self.poll(10 ** 12)
        self.assertTrue(oldest)
        self.assertLess(oldest[0]["RecordId"], 10 ** 12)

    def test_a_missing_log_is_reported(self):
        with self.assertRaises(RuntimeError):
            self.poll(channel="No-Such-Log/Operational")

    def test_fields_and_time_are_read(self):
        events = self.poll()
        self.assertTrue(any(self.forwarder._extract_fields(e["Xml"]) for e in events))
        self.assertIsInstance(self.forwarder._delay_note(events[0]["TimeCreated"]), str)

    def test_a_poll_sends_events_and_moves_on(self):
        sent = []
        types = {e["Id"]: "Test" for e in self.poll()}
        with mock.patch.object(self.forwarder, "send_event", lambda p: sent.append(p) or True), \
                mock.patch.object(self.forwarder, "EVENT_TYPE_MAP", types):
            _, record = self.forwarder._poll_channel("System", "System", self.start, 0)
        self.assertTrue(sent)
        self.assertGreater(record, 0)


@unittest.skipUnless(WINDOWS, "needs a Windows event log")
class CollectorOnWindows(unittest.TestCase):
    def test_reads_the_system_log(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder, \
                mock.patch.dict(os.environ, {"SIEM_DATA_DIR": folder}):
            import collector
            import win32evtlog
            seen = []
            newest = collector._init_log_state(None, "System")
            self.assertGreater(newest, 0)
            flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            handle = win32evtlog.OpenEventLog(None, "System")
            ids = {e.EventID & 0xFFFF: "Test" for e in win32evtlog.ReadEventLog(handle, flags, 0)}
            win32evtlog.CloseEventLog(handle)
            with mock.patch.object(collector, "EVENT_TYPE_MAP", ids), \
                    mock.patch.object(collector, "save_event",
                                      lambda **e: seen.append(e) or ({**e, "id": 1}, [])):
                last = collector._poll_log(None, "System", 0, flags)
        self.assertTrue(seen)
        self.assertGreaterEqual(last, newest)


if __name__ == "__main__":
    unittest.main()
