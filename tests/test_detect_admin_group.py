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


class AdminGroupChange(DetectionTestCase):
    def test_new_user_added_to_administrators_through_the_forwarder(self):
        created = forwarded("Security", 4720, TargetUserName="eve", SubjectUserName="helpdesk")
        added = forwarded("Security", 4732, TargetUserName="Administrators", SubjectUserName="helpdesk",
                          MemberName="-")
        alert = self.feed(created, added)[0]
        self.assertEqual((alert["severity"], alert["related_user"]), ("Critical", "eve"))

    def test_the_group_or_the_administrator_is_never_named_as_the_account(self):
        added = forwarded("Security", 4732, TargetUserName="Administrators", SubjectUserName="helpdesk",
                          MemberName="-")
        self.assertEqual(self.feed(added)[0]["related_user"], "UNKNOWN")
        added = forwarded("Security", 4732, TargetUserName="Administrators", SubjectUserName="helpdesk",
                          MemberName="CN=Eve Doe,CN=Users,DC=lab")
        self.assertEqual(self.feed(added)[0]["related_user"], "Eve Doe")

    def test_default_users_group_is_not_an_escalation(self):
        created = forwarded("Security", 4720, TargetUserName="eve", SubjectUserName="helpdesk")
        added = forwarded("Security", 4732, TargetUserName="Users", SubjectUserName="helpdesk", MemberName="-")
        self.assertSilent("Privilege Escalation", created, added)
        text = "Member:\r\n\tAccount Name:\t-\r\n\r\nGroup:\r\n\tGroup Name:\tUsers\r\n\tGroup Domain:\tBuiltin\r\n"
        self.assertSilent("Privilege Escalation", local_event(4732, ["-"], text))

    def test_demo_sequence_still_critical(self):
        self.assertEqual(self.feed(*collector._privilege_escalation_sequence())[0]["severity"], "Critical")


if __name__ == "__main__":
    unittest.main()
