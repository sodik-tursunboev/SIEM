"""What the analyst gets to see of the detection data."""
import csv
import io
import re
import unittest

from web_base import WebTestCase, db


class Pages(WebTestCase):
    def test_the_real_sender_of_an_event_is_shown_next_to_the_claimed_host(self):
        db.insert_log({"timestamp": "2026-01-01T00:00:00", "source": "Security", "event_id": 4625, "event_type": "X",
                       "user": "bob", "source_ip": "", "host": "DC01", "message": "m", "sender_ip": "192.0.2.66"})
        client = self.client("vic")
        self.assertEqual(client.get("/api/logs").get_json()["logs"][0]["sender_ip"], "192.0.2.66")
        rows = list(csv.DictReader(io.StringIO(client.get("/api/logs/export.csv").get_data(as_text=True))))
        self.assertIn(("DC01", "192.0.2.66"), [(r["host"], r["sender_ip"]) for r in rows])
        for page in ("/", "/hunting", "/iocs"):
            with self.subTest(page=page):
                uses = re.findall(r"\$\{([^{}]*sender_ip[^{}]*)\}", client.get(page).get_data(as_text=True))
                self.assertEqual(uses, ["escapeHtml(l.sender_ip)"])

    def test_the_ai_page_says_what_leaves_the_machine_before_the_click(self):
        page = self.client("ana").get("/ai-summary").get_data(as_text=True)
        self.assertRegex(page, r"(?s)sends the alerts.*user names, IP addresses.*Anthropic or Groq")


if __name__ == "__main__":
    unittest.main()
