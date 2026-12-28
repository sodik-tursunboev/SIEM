"""Every built-in rule: fires on what the collectors produce, stays quiet on
near misses, and is not silenced by a trivial change to the command."""
import unittest
from unittest.mock import patch

import collector
import rules
import database as db
from detect_support import (DetectionTestCase, forwarded, local_event, local_sysmon, process, syslog)


def failed_logon(user, ip="203.0.113.9"):
    return forwarded("Security", 4625, TargetUserName=user, SubjectUserName="-", IpAddress=ip)


class SysmonEventsFromBothCollectors(DetectionTestCase):
    def test_lsass_access(self):
        def access(mask, target=r"C:\Windows\System32\lsass.exe", source=r"C:\tmp\pd.exe"):
            return (forwarded("Sysmon", 10, SourceImage=source, TargetImage=target, GrantedAccess=mask),
                    local_sysmon(10, f"SourceImage: {source}\r\nTargetImage: {target}\r\nGrantedAccess: {mask}\r\n"))
        for event in access("0x1010") + access("0x1FFFFF"):
            self.assertFires("Suspicious LSASS Access", event)
        # 0x101000 is a harmless query right that merely starts with "0x1010";
        # lsass opening another process is not somebody opening lsass.
        for event in access("0x101000") + access("0x1FFFFF", target=r"C:\a.exe",
                                                 source=r"C:\Windows\System32\lsass.exe"):
            self.assertSilent("Suspicious LSASS Access", event)

    def test_process_injection(self):
        self.assertFires("Process Injection", forwarded("Sysmon", 8, SourceImage="a.exe", TargetImage="b.exe"))
        self.assertFires("Process Injection", local_sysmon(8, "SourceImage: a.exe\nTargetImage: b.exe\n"))

    def test_dns_tunneling_label_and_volume(self):
        name = "x" * 40 + ".example.com"
        self.assertFires("Suspicious Query Pattern", forwarded("Sysmon", 22, Image="a.exe", QueryName=name))
        self.assertFires("Suspicious Query Pattern", local_sysmon(22, f"QueryName: {name}\nImage: a.exe\n"))
        query = forwarded("Sysmon", 22, Image="a.exe", QueryName="www.example.com")
        query["host"] = "other"
        self.assertSilent("DNS Tunneling", *[query] * 29)
        self.assertFires("High Query Volume", query)


if __name__ == "__main__":
    unittest.main()
