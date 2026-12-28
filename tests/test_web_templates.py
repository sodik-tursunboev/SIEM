"""Log fields are written by whoever attacks the monitored machine. None of
them may become markup or script in the analyst's browser."""
import glob
import html
import json
import os
import re
import shutil
import subprocess
import unittest

from web_base import WebTestCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOSTILE = ["plain", "it's", "&#39;);x();//", "&apos;,x(),&apos;", "\\');x();//", "\\", '"><b onx=x()>', "</script>",
           "a\nb\r", "&amp;#39;", "${x()}"]


def template(name):
    with open(os.path.join(ROOT, "templates", name), encoding="utf-8") as f:
        return f.read()


class Escaping(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_a_value_inside_an_inline_handler_stays_a_value(self):
        """What the browser does: decode the attribute, then run it as code."""
        script = open(os.path.join(ROOT, "static", "utils.js"), encoding="utf-8").read()
        script += "\nprocess.stdout.write(JSON.parse(process.argv[1]).map(escapeJsAttr).join('\\0'));"
        out = subprocess.run(["node", "-e", script, json.dumps(HOSTILE)], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        for value, attribute in zip(HOSTILE, out.stdout.split("\0"), strict=True):
            with self.subTest(value=value):
                self.assertNotIn('"', attribute)
                code = "process.stdout.write(JSON.stringify('" + html.unescape(attribute) + "'))"
                back = subprocess.run(["node", "-e", code], capture_output=True, text=True, timeout=30)
                self.assertEqual(back.returncode, 0, back.stderr[:300])
                self.assertEqual(json.loads(back.stdout), value)

    def test_every_value_in_an_inline_handler_is_escaped_for_it(self):
        for path in glob.glob(os.path.join(ROOT, "templates", "*.html")):
            with open(path, encoding="utf-8") as f:
                for handler in re.findall(r'\son\w+="([^"]*)"', f.read()):
                    for value in re.findall(r"'\$\{(.*?)\}'", handler):
                        self.assertRegex(value, r"^escapeJsAttr\(.*\)$", os.path.basename(path))


class CasePage(WebTestCase):
    def test_the_case_number_from_the_address_stays_a_string(self):
        """HTML escaping does nothing about a backslash in a script."""
        page = self.client("ana").get("/cases/..%5C%5C..%5C%5Cusers").get_data(as_text=True)
        self.assertIn(r'encodeURIComponent("..\\\\..\\\\users")', page)
        page = self.client("ana").get("/cases/x%3C%2Fscript%3E%22").get_data(as_text=True)
        self.assertNotIn("x</script>", page)


if __name__ == "__main__":
    unittest.main()
