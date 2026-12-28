"""Sigma support against the parts of the specification it claims to cover."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from flask import Flask

import database as db
import sigma_rules
from detect_support import DetectionTestCase, forwarded, local_sysmon, process

EVENT = process(r"powershell.exe -nop -c whoami | iex", image=r"C:\Windows\System32\powershell.exe",
                parent=r"C:\Office\WINWORD.EXE", user=r"LAB\bob")


def match(detection, event=EVENT):
    return sigma_rules._rule_matches({"title": "t", "detection": detection}, event)


def one(selection, event=EVENT):
    return match({"selection": selection, "condition": "selection"}, event)


class Conditions(unittest.TestCase):
    YES, NO = {"EventID": 4688}, {"EventID": 1102}

    def check(self, condition, expected, **selections):
        with self.subTest(condition=condition):
            self.assertIs(bool(match({**selections, "condition": condition})), expected)

    def test_and_or_not_and_brackets(self):
        s = dict(a=self.YES, b=self.NO, c=self.YES)
        for condition, expected in (("a", True), ("b", False), ("a and b", False), ("a or b", True),
                                    ("b or a", True), ("a and not b", True), ("not a", False), ("not b", True),
                                    ("a and (b or c)", True), ("(a and b) or c", True), ("a and not (b or c)", False),
                                    ("b and b or a", True), ("A AND a", None), ("a AND NOT b", True)):
            if expected is not None:
                self.check(condition, expected, **s)

    def test_quantifiers(self):
        s = dict(selection_a=self.YES, selection_b=self.NO, filter_x=self.NO)
        for condition, expected in (("1 of selection_*", True), ("all of selection_*", False), ("1 of them", True),
                                    ("any of filter_*", False), ("all of them", False),
                                    ("1 of selection_* and not 1 of filter_*", True)):
            self.check(condition, expected, **s)

    def test_keywords_and_lists_of_maps(self):
        self.check("keywords", True, keywords=["nothing", "WHOAMI"])
        self.check("keywords", False, keywords=["nothing"])
        self.check("1 of them", False, keywords=["nothing"])  # used to match every event
        self.check("selection", True, selection=[self.NO, self.YES])

    def test_empty_selection_matches_nothing(self):
        self.check("selection", False, selection={})
        self.check("selection", False, selection=[])

    def test_selection_names_keep_their_case(self):
        self.check("Selection and Other", False, Selection=self.YES, Other=self.NO)


class Values(unittest.TestCase):
    def test_modifiers(self):
        for selection, expected in (
                ({"Image|endswith": "\\PowerShell.exe"}, True), ({"Image|endswith": "\\cmd.exe"}, False),
                ({"Image|startswith": "C:\\Windows\\"}, True), ({"Image|startswith": "\\Windows"}, False),
                ({"CommandLine|contains": "whoami"}, True), ({"CommandLine|contains": ["x1", "IEX"]}, True),
                ({"CommandLine|contains|all": ["-nop", "iex"]}, True),
                ({"CommandLine|contains|all": ["-nop", "zzz"]}, False),
                ({"ParentImage|endswith": "\\winword.exe"}, True), ({"ParentImage|endswith": "\\excel.exe"}, False)):
            with self.subTest(selection=selection):
                self.assertIs(one(selection), expected)

    def test_wildcards_and_escapes(self):
        for pattern, expected in (("*\\powershell.exe", True), ("C:\\Windows\\\\*", True),
                                  ("C:\\Windows\\*", False),  # "\\*" is a literal star in Sigma
                                  ("*\\power?hell.exe", True),
                                  ("*\\power??hell.exe", False), ("*shell*System32*", False), ("*System32*shell*", True),
                                  ("*\\*.exe", False), ("*\\\\*.exe", True)):
            with self.subTest(pattern=pattern):
                self.assertIs(one({"Image": pattern}), expected)

    def test_columns_compare_whole_values(self):
        for selection, expected in (({"User": "bob"}, True), ({"User": "LAB\\BOB"}, True), ({"User": "bo"}, False),
                                    ({"User": "b*"}, True), ({"EventID": "4688"}, True), ({"EventID": 468}, False),
                                    ({"EventID": [1, 2]}, True)):  # Sysmon process creation is 1, stored as 4688
            with self.subTest(selection=selection):
                self.assertIs(one(selection), expected)
        logon = forwarded("Security", 4625, TargetUserName="sqladmin", IpAddress="10.0.0.11")
        self.assertFalse(one({"TargetUserName": "admin"}, logon))
        self.assertFalse(one({"IpAddress": "10.0.0.1"}, logon))
        self.assertTrue(one({"IpAddress": "10.0.0.1*"}, logon))

    def test_null_and_empty(self):
        self.assertTrue(one({"EventID": 4688, "IpAddress": None}))
        self.assertTrue(one({"IpAddress": ""}))
        self.assertFalse(one({"User": None}))
        self.assertFalse(one({"User": ""}))

    def test_both_collectors_and_fake_fields(self):
        local = local_sysmon(1, "Image: C:\\T\\evil.exe\nCommandLine: evil -x\nUser: LAB\\bob\n")
        self.assertTrue(one({"Image|endswith": "\\evil.exe"}, local))
        access = dict(SourceImage="C:\\a.exe", TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1010")
        rule = {"TargetImage|endswith": "\\lsass.exe", "GrantedAccess": "0x1010"}
        self.assertTrue(one(rule, forwarded("Sysmon", 10, **access)))
        self.assertTrue(one(rule, local_sysmon(10, "\n".join(f"{k}: {v}" for k, v in access.items()))))
        spoof = process(r"evil | Image=C:\ok.exe | bad", image=r"C:\T\evil.exe")
        self.assertTrue(one({"Image|endswith": "\\evil.exe"}, spoof))
        self.assertTrue(one({"CommandLine|contains": "| bad"}, spoof))

    def test_many_wildcards_stay_fast(self):
        event = {**EVENT, "message": "CommandLine=" + "a" * 20000}
        start = time.time()
        self.assertFalse(one({"CommandLine": "*a" * 30 + "*b"}, event))
        self.assertLess(time.time() - start, 1)


class RuleFiles(DetectionTestCase):
    GOOD = "title: {0}\nlevel: {1}\ndetection:\n  s:\n    EventID: 4688\n  condition: s\n"

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        p = patch.object(sigma_rules, "CUSTOM_RULES_DIR", os.path.join(self.dir.name, "mine"), create=True)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(lambda: [os.remove(os.path.join(sigma_rules.RULES_DIR, f))
                                 for f in os.listdir(sigma_rules.RULES_DIR) if f.startswith("custom_")])
        app = Flask(__name__)
        app.secret_key = "t"
        app.register_blueprint(sigma_rules.bp)
        self.client = app.test_client()
        db.create_user("ana", "x", "Analyst")
        with self.client.session_transaction() as s:
            s.update(user_id=1, username="ana", role="Analyst")

    def save(self, text):
        return self.client.post("/api/sigma", json={"yaml": text})

    def test_custom_rules_live_in_the_data_folder_and_are_used(self):
        # The bundled folder is a temporary one in the .exe, emptied on exit.
        name = self.save(self.GOOD.format("My rule", "high")).get_json()["filename"]
        self.assertTrue(os.path.exists(os.path.join(self.dir.name, "mine", name)))
        self.assertFires("[Sigma] My rule", process("x"))
        self.assertEqual(self.client.post(f"/api/sigma/{name}/delete").status_code, 200)
        self.assertSilent("[Sigma] My rule", process("x"))

    def test_the_packaged_app_keeps_custom_rules_outside_its_temporary_folder(self):
        code = ("import sys; sys.frozen = True; sys._MEIPASS = sys.argv[1]\n"
                "import sigma_rules as s; print(s.save_new_rule(sys.argv[2])); print(s.CUSTOM_RULES_DIR)")
        bundle, data = os.path.join(self.dir.name, "_MEI1"), os.path.join(self.dir.name, "data")
        out = subprocess.run([sys.executable, "-W", "ignore", "-c", code, bundle, self.GOOD.format("Keep", "low")],
                             env={**os.environ, "SIEM_DATA_DIR": data}, cwd=os.path.dirname(sigma_rules.__file__),
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(os.path.exists(os.path.join(data, "sigma_rules", "custom_keep.yml")))
        self.assertFalse(os.path.exists(bundle))

    def test_every_matching_rule_raises_its_alert(self):
        self.save(self.GOOD.format("AAA noisy", "low"))
        names = self.names(process("mimikatz"))
        self.assertIn("[Sigma] AAA noisy", names)
        self.assertIn("[Sigma] Credential Dumping Tool Execution", names)
        self.assertEqual(sigma_rules.evaluate_sigma(process("mimikatz"))["severity"], "Critical")

    def test_rules_that_could_never_work_are_refused_with_a_reason(self):
        head = "title: x\ndetection:\n"
        for body in ("  s:\n    CommandLine|re: 'a+'\n  condition: s\n",
                     "  s:\n    EventID: 1\n  condition: s | count() > 5\n",
                     "  s:\n    EventID: 1\n  condition: s and other\n",
                     "  s:\n    EventID: 1\n  condition: (s\n", "  s: {}\n  condition: s\n",
                     "  s: 5\n  condition: s\n", "  condition: s\n", "  s:\n    EventID: {a: 1}\n  condition: s\n"):
            with self.subTest(body=body):
                response = self.save(head + body)
                self.assertEqual(response.status_code, 400)
                self.assertGreater(len(response.get_json()["error"]), 10)
        for text in ("title: x\ndetection:\n", "title: x\ndetection: 'condition: s'\n", "- a\n", "x: [", "",
                     "title: 5\ndetection: []\n", "[" * 5000):
            with self.subTest(text=text[:30]):
                self.assertEqual(self.save(text).status_code, 400)
        self.assertEqual(self.client.post("/api/sigma", json={"yaml": 5}).status_code, 400)
        self.assertEqual(self.client.post("/api/sigma", json=[1]).status_code, 400)

    def test_yaml_expansion_bomb_is_refused(self):
        text = "a: &a [x,x,x,x,x,x,x,x,x,x]\n" + "".join(
            f"{chr(98 + i)}: &{chr(98 + i)} [{','.join(['*' + chr(97 + i)] * 10)}]\n" for i in range(7))
        self.assertEqual(self.save(text + self.GOOD.format("x", "low") + "tags: *h\n").status_code, 400)

    def test_blank_optional_fields_do_not_cost_the_alert(self):
        self.save(self.GOOD.format("Blank", "") + "description:\ntags:\n")
        self.save(self.GOOD.format("Odd", "HIGH") + "description: [a]\ntags: attack.t1059\n")
        names = self.names(process("x"))
        self.assertIn("[Sigma] Blank", names)
        self.assertIn("[Sigma] Odd", names)
        self.assertEqual(self.client.get("/api/sigma").status_code, 200)

    def test_a_broken_file_is_shown_as_inactive_and_hurts_no_other_rule(self):
        os.makedirs(sigma_rules.CUSTOM_RULES_DIR)
        for name, text in (("custom_a.yml", "title: a\ndetection: text\n"), ("custom_b.yml", "x: ["),
                           ("custom_c.yml", "title: c\ndetection:\n  s:\n    A|re: x\n  condition: s\n")):
            with open(os.path.join(sigma_rules.CUSTOM_RULES_DIR, name), "w") as f:
                f.write(text)
        self.assertFires("Credential Dumping Tool", process("mimikatz"))
        listed = {r["file"]: r for r in self.client.get("/api/sigma").get_json()}
        for name in ("custom_a.yml", "custom_b.yml", "custom_c.yml"):
            self.assertIn("NOT ACTIVE", listed[name]["condition"])
        self.assertNotIn("NOT ACTIVE", listed["credential_dumping_tool.yml"]["condition"])

    def test_two_titles_never_share_a_file(self):
        first = self.save(self.GOOD.format("a b", "low")).get_json()["filename"]
        self.assertEqual(self.save(self.GOOD.format("a_b", "low")).status_code, 400)
        self.assertEqual(self.save(self.GOOD.format("a b", "high")).get_json()["filename"], first)

    def test_shipped_rules_cannot_be_deleted_and_paths_cannot_escape(self):
        victim = os.path.join(self.dir.name, "custom_x.yml")
        open(victim, "w").close()
        for name in ("credential_dumping_tool.yml", "../custom_x.yml", "%2e%2e%2fcustom_x.yml"):
            self.client.post(f"/api/sigma/{name}/delete")
        self.assertTrue(os.path.exists(victim))
        self.assertTrue(os.path.exists(os.path.join(sigma_rules.RULES_DIR, "credential_dumping_tool.yml")))
        self.assertEqual(self.client.post("/api/sigma/credential_dumping_tool.yml/delete").status_code, 400)

    def test_shipped_powershell_rule_needs_powershell(self):
        self.assertSilent("Encoded PowerShell", process("gpg --encrypt a.txt", image=r"C:\gpg\gpg.exe"))
        self.assertFires("Encoded PowerShell", process("powershell -enc SQBFAFgA"))


if __name__ == "__main__":
    unittest.main()
