"""Log fields are written by whoever attacks the monitored machine. None of
them may become markup or script in the analyst's browser."""
import glob
import os
import re
import unittest

from web_base import WebTestCase

from test_web_access import ROUTES, concrete

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = [concrete(rule) for (method, rule), need in ROUTES.items()
         if method == "GET" and not rule.startswith(("/api/", "/static/", "/logout"))]


def sources():
    for path in glob.glob(os.path.join(ROOT, "templates", "*.html")) + glob.glob(os.path.join(ROOT, "static", "*.js")):
        with open(path, encoding="utf-8") as f:
            yield os.path.basename(path), f.read()


class Policy(WebTestCase):
    def test_only_the_pages_own_scripts_may_run(self):
        client = self.client("root")
        self.assertGreaterEqual(len(PAGES), 18)
        for path in PAGES:
            with self.subTest(page=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 200)
                policy = dict(part.strip().split(" ", 1) for part in
                              response.headers["Content-Security-Policy"].split(";"))
                nonce = re.fullmatch(r"'self' 'nonce-([\w-]{20,})'", policy["script-src"]).group(1)
                page = response.get_data(as_text=True)
                for tag in re.findall(r"<script\b[^>]*>", page):
                    self.assertTrue(f'nonce="{nonce}"' in tag or 'src="/static/' in tag, tag)

    def test_the_nonce_is_new_every_time(self):
        client = self.client()
        policies = {client.get("/login").headers["Content-Security-Policy"] for _ in range(5)}
        self.assertEqual(len(policies), 5)

    def test_an_answer_without_a_page_allows_no_inline_script(self):
        policy = self.client().get("/nothing-here").headers["Content-Security-Policy"]
        self.assertIn("script-src 'self';", policy)

    def test_no_inline_handler_is_left(self):
        """The policy blocks them, so such a button would do nothing."""
        for name, text in sources():
            text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
            self.assertEqual(re.findall(r"\son[a-z]+=[\"'][^\"']*", text), [], name)
            self.assertNotIn("javascript:", text, name)

    def test_every_action_a_button_names_exists_on_its_page(self):
        for name, text in sources():
            for kind, action in re.findall(r'data-(click|change|focusout|submit)="(\w+)"', text):
                with self.subTest(page=name, action=action):
                    registered = re.findall(rf"onEvent\('{kind}', (\w+);?|onEvent\('{kind}', \{{(.*?)\}}\);", text, re.S)
                    self.assertTrue(registered, "no onEvent() for it")
                    self.assertRegex(text, rf"\b{action}\b\s*[,:}}]")

    def test_no_page_contacts_another_server(self):
        for name, text in sources():
            self.assertEqual(re.findall(r'(?:src|href)="(?:https?:)?//[^"]*', text), [], name)

    def test_values_in_data_attributes_are_escaped(self):
        for name, text in sources():
            for value in re.findall(r'data-[\w-]+="\$\{(.*?)\}"', text):
                self.assertRegex(value, r"^(escapeHtml\(.*\)|\w+\.id)$", name)


class CasePage(WebTestCase):
    def test_the_case_number_from_the_address_stays_a_string(self):
        """HTML escaping does nothing about a backslash in a script."""
        page = self.client("ana").get("/cases/..%5C%5C..%5C%5Cusers").get_data(as_text=True)
        self.assertIn(r'encodeURIComponent("..\\\\..\\\\users")', page)
        page = self.client("ana").get("/cases/x%3C%2Fscript%3E%22").get_data(as_text=True)
        self.assertNotIn("x</script>", page)


if __name__ == "__main__":
    unittest.main()
