"""Response actions: right target, right machine, once, and nothing a log line
can turn into something else. No real command is ever run."""
import subprocess
import unittest
from unittest.mock import patch

import database as db
import soar
from detect_support import DetectionTestCase, forwarded, process, syslog


class SoarTestCase(DetectionTestCase):
    def setUp(self):
        super().setUp()
        for target, value in (("IS_WINDOWS", True), ("_local_names", lambda: {"siem-pc"}),
                              ("_own_accounts", lambda: {"operator"}), ("_own_addresses", lambda: {"203.0.113.200"})):
            p = patch.object(soar, target, value, create=True)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(soar.subprocess, "run",
                         return_value=subprocess.CompletedProcess([], 0, "Ok.", ""))
        self.run_mock = p.start()
        self.addCleanup(p.stop)

    def queue(self, action_type, target, host="SIEM-PC"):
        rule = "Brute Force test" if action_type == "block_ip" else "Privilege Escalation test"
        log_id = db.insert_log(dict(timestamp="2026-01-01T00:00:00", source="Security", event_id=1, event_type="x",
                                    user="", source_ip="", host=host, message=""))
        alert = dict(timestamp="2026-01-01T00:00:00", rule_name=rule, severity="High", description="",
                     related_user=target if action_type == "disable_user" else "victim",
                     related_ip=target if action_type == "block_ip" else "", log_id=log_id)
        alert["id"] = db.insert_alert(alert)
        return soar.check_playbooks(alert)

    def status(self, action_id):
        return db.get_soar_action(action_id)["status"]


class Targets(SoarTestCase):
    def test_ordinary_targets_are_queued_and_run_as_separate_arguments(self):
        block, disable = self.queue("block_ip", "203.0.113.9"), self.queue("disable_user", "eve")
        self.run_mock.assert_not_called()
        for action in (block, disable):
            self.assertEqual(self.status(action), "Pending")
            self.assertTrue(soar.execute_action(action, "ana")["ok"])
        commands = [c.args[0] for c in self.run_mock.call_args_list]
        self.assertTrue(commands[0][0].lower().endswith("system32\\netsh.exe"))
        self.assertIn("remoteip=203.0.113.9", commands[0])
        self.assertTrue(commands[1][0].lower().endswith("system32\\net.exe"))
        self.assertEqual(commands[1][1:], ["user", "eve", "/active:no"])
        self.assertFalse(any(c.kwargs.get("shell") for c in self.run_mock.call_args_list))

    def test_addresses_that_must_never_be_blocked(self):
        for ip in ("10.0.0.1", " 10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.1", "169.254.1.1",
                   "100.64.0.1", "127.0.0.1", "::ffff:10.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1",
                   "999.1.1.1", "010.0.0.1", "203.0.113.9\n", "any", "203.0.113.9,LocalSubnet", "::1"):
            with self.subTest(ip=ip):
                action = self.queue("block_ip", ip)
                if self.status(action) == "Pending":  # only a clean single address may get this far
                    self.assertEqual(ip.strip(), "203.0.113.9")
                    soar.execute_action(action, "ana")
                    self.assertIn("remoteip=203.0.113.9", self.run_mock.call_args.args[0])
                else:
                    self.assertEqual(self.status(action), "Blocked")

    def test_accounts_that_must_never_be_disabled(self):
        for user in ("Administrator", "administrator ", "LAB\\Administrator", "SIEM-PC\\admin",
                     "NT AUTHORITY\\SYSTEM", "Operator", "UNKNOWN", "-", "/domain", "eve /delete /y",
                     "*", "a\"b", "LAB\\bob", "bob@lab.local", "eve\n"):
            with self.subTest(user=user):
                action = self.queue("disable_user", user)
                if self.status(action) == "Pending":
                    self.assertEqual(user.strip(), "eve")
                else:
                    self.assertEqual(self.status(action), "Blocked")
        self.run_mock.assert_not_called()

    def test_account_of_this_machine_written_with_its_name(self):
        soar.execute_action(self.queue("disable_user", "SIEM-PC\\eve"), "ana")
        self.assertEqual(self.run_mock.call_args.args[0][2], "eve")

    def test_an_account_seen_on_another_host_is_not_disabled_here(self):
        action = self.queue("disable_user", "eve", host="web01")
        self.assertEqual(self.status(action), "Blocked")
        self.assertIn("web01", db.get_soar_action(action)["reason"])
        self.assertIn("web01", db.get_soar_action(self.queue("block_ip", "203.0.113.9", host="web01"))["reason"])

    def test_guardrails_are_checked_again_when_the_action_runs(self):
        action = db.insert_soar_action(dict(
            timestamp="t", alert_id=None, rule_name="r", action_type="block_ip", target="172.16.0.1",
            status="Pending", reason="", executed_by=None, executed_at=None, result_message=None))
        self.assertFalse(soar.execute_action(action, "ana")["ok"])
        self.assertEqual(self.status(action), "Blocked")
        self.run_mock.assert_not_called()

    def test_own_and_approvers_address_are_refused(self):
        for ip, requester in (("203.0.113.200", None), ("198.51.100.4", "198.51.100.4")):
            action = self.queue("block_ip", ip)
            self.assertFalse(soar.execute_action(action, "ana", requester_ip=requester)["ok"])
            self.assertEqual(self.status(action), "Blocked")
        self.run_mock.assert_not_called()


class Lifecycle(SoarTestCase):
    def test_two_approvals_at_once_run_the_command_once(self):
        action = self.queue("block_ip", "203.0.113.9")
        first_read = db.get_soar_action(action)
        self.assertTrue(soar.execute_action(action, "ana")["ok"])
        with patch.object(db, "get_soar_action", return_value=first_read):  # read before the first one finished
            self.assertFalse(soar.execute_action(action, "bob")["ok"])
            self.assertFalse(soar.reject_action(action, "bob")["ok"])
        self.assertEqual(self.run_mock.call_count, 1)
        self.assertEqual(self.status(action), "Executed")

    def test_a_flood_of_alerts_queues_one_action(self):
        ids = {self.queue("block_ip", "203.0.113.9") for _ in range(20)}
        self.assertEqual(len(ids), 1)
        self.assertEqual(len(db.list_soar_actions()), 1)
        soar.reject_action(ids.pop(), "ana")
        self.queue("block_ip", "203.0.113.9")
        self.assertEqual(len(db.list_soar_actions()), 2)

    def test_nothing_runs_without_approval_by_default(self):
        self.assertEqual(soar.AUTO_FIRE_RULES, set())
        self.feed(*[syslog("sshd", "Failed password for root from 203.0.113.9 port 22 ssh2")] * 6)
        self.feed(forwarded("Security", 4732, TargetUserName="Administrators", MemberName="CN=eve"))
        self.feed(process("mimikatz"))
        self.run_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
