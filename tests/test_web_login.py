"""The sign-in form: redirects, guessing limits, and what a stranger can do with them."""
import threading
import time
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from web_base import PASSWORD, WebTestCase, auth, db, siem


class Login(WebTestCase):
    def attempt(self, username, password="wrong", ip="198.51.100.7", **headers):
        """True if it signed in."""
        response = self.client(ip=ip).post("/login", data={"username": username, "password": password},
                                           headers=headers)
        return response.status_code == 302

    def failures(self):
        conn = db.get_connection()
        try:
            return conn.execute("SELECT COUNT(*) c FROM login_attempts WHERE success = 0").fetchone()["c"]
        finally:
            conn.close()

    def age_attempts(self, minutes):
        conn = db.get_connection()
        for row in conn.execute("SELECT id, timestamp FROM login_attempts").fetchall():
            older = datetime.fromisoformat(row["timestamp"]) - timedelta(minutes=minutes)
            conn.execute("UPDATE login_attempts SET timestamp = ? WHERE id = ?", (older.isoformat(), row["id"]))
        conn.commit()
        conn.close()


class Redirects(Login):
    def after_login(self, target):
        return self.client().post("/login", query_string={"next": target},
                                  data={"username": "vic", "password": PASSWORD}).location

    def test_login_goes_on_to_a_page_of_this_site(self):
        self.assertEqual(self.after_login("/hunting"), "/hunting")
        self.assertEqual(self.after_login("/cases/INC-001?x=1"), "/cases/INC-001?x=1")
        self.assertEqual(self.after_login(""), "/")

    def test_login_never_goes_on_to_another_site(self):
        for target in ("https://evil.example/", "//evil.example/", "/\\evil.example/", "\\\\evil.example",
                       "/\t/evil.example/", "/\n/evil.example", "\t//evil.example", " //evil.example",
                       "javascript:alert(1)", "http:evil.example", "evil.example"):
            with self.subTest(target=target):
                self.assertEqual(self.after_login(target), "/")

    def test_a_refused_page_does_not_send_the_user_to_the_site_that_linked_it(self):
        response = self.client("vic").get("/users", headers={"Referer": "https://evil.example/"})
        self.assertEqual(response.location, "/")


class Guessing(Login):
    def test_five_failures_lock_the_name_for_a_new_address(self):
        for _ in range(5):
            self.assertFalse(self.attempt("ana"))
        self.assertFalse(self.attempt("ana", PASSWORD))

    def test_parallel_guesses_do_not_slip_past_the_limit(self):
        checked = []

        def slow_check(username, password):
            checked.append(password)
            time.sleep(0.05)   # the real hash takes about this long

        with patch.object(auth, "verify_login", slow_check):
            threads = [threading.Thread(target=self.attempt, args=("ana", str(n))) for n in range(20)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(len(checked), db.LOGIN_LOCKOUT_THRESHOLD)

    def test_a_forged_forwarding_header_changes_nothing(self):
        for n in range(db.LOGIN_IP_THRESHOLD):
            self.attempt(f"user{n}", **{"X-Forwarded-For": f"203.0.113.{n}"})
        self.assertFalse(self.attempt("ana", PASSWORD, **{"X-Forwarded-For": "203.0.113.99"}))
        self.assertTrue(self.attempt("ana", PASSWORD, ip="192.0.2.44"))

    def test_the_lock_ends_even_when_somebody_keeps_trying(self):
        for _ in range(5):
            self.attempt("ana")
        for _ in range(3):
            self.age_attempts(5)
            for _ in range(2):
                self.attempt("ana")   # refused, so it must not count as a new failure
        self.age_attempts(1)
        self.assertTrue(self.attempt("ana", PASSWORD))

    def test_a_stranger_cannot_lock_a_user_out_of_their_own_machine(self):
        self.assertTrue(self.attempt("root", PASSWORD, ip="192.0.2.5"))
        for _ in range(8):
            self.attempt("root", ip="198.51.100.7")
        self.assertFalse(self.attempt("root", PASSWORD, ip="198.51.100.8"), "still locked for strangers")
        self.assertTrue(self.attempt("root", PASSWORD, ip="192.0.2.5"))
        for _ in range(5):
            self.attempt("root", ip="192.0.2.5")
        self.assertFalse(self.attempt("root", PASSWORD, ip="192.0.2.5"), "own failures still count")

    def test_an_unknown_name_takes_as_long_as_a_known_one(self):
        """Counts the expensive step instead of timing it."""
        with patch.object(auth, "check_password_hash", return_value=False) as check:
            self.attempt("ana")
            self.attempt("nobody-by-that-name")
        self.assertEqual(check.call_count, 2)
        for call in check.call_args_list:
            self.assertGreater(len(call.args[0]), 40)

    def test_the_account_page_counts_wrong_passwords_too(self):
        client = self.client("ana")
        with patch.object(auth, "verify_login", return_value=None) as check:
            for n in range(9):
                client.post("/account", data={"current_password": f"guess {n}", "new_password": "another good one",
                                              "confirm_password": "another good one"})
        self.assertEqual(check.call_count, db.LOGIN_LOCKOUT_THRESHOLD)

    def test_demo_visitors_cannot_lock_each_other_out(self):
        with patch.object(siem, "PUBLIC_DEMO", True):
            db.create_user("demo", db.get_user_by_username("vic")["password_hash"], "Viewer")
            for _ in range(6):
                self.attempt("demo")
            self.assertTrue(self.attempt("demo", PASSWORD, ip="192.0.2.77"))


class Flooding(Login):
    """What one unauthenticated client can make the server store and send."""

    def test_refused_attempts_do_not_flood_the_alert_list(self):
        with patch.object(siem.collector, "save_event", wraps=siem.collector.save_event) as save:
            for _ in range(60):
                self.attempt("ana")
        self.assertGreater(save.call_count, 5, "the refusal itself is still reported")
        self.assertLessEqual(save.call_count, 8)
        self.assertEqual(self.failures(), 5)

    def test_refused_attempts_are_reported_again_later(self):
        with patch.object(siem.collector, "save_event") as save:
            for _ in range(7):
                self.attempt("ana")
            count = save.call_count
            with patch.object(siem.time_module, "monotonic", return_value=time.monotonic() + 61):
                self.attempt("ana")
        self.assertEqual(save.call_count, count + 1)

    def test_a_second_attacker_on_the_same_account_is_reported(self):
        with patch.object(siem.collector, "save_event") as save:
            for ip in ("198.51.100.7",) * 7 + ("198.51.100.8",) * 2:
                self.attempt("ana", ip=ip)
        self.assertEqual([c.kwargs["source_ip"] for c in save.call_args_list],
                         ["198.51.100.7"] * 6 + ["198.51.100.8"])

    def test_a_huge_name_is_cut(self):
        with patch.object(siem.collector, "save_event") as save:
            self.attempt("A" * 200_000)
        self.assertLessEqual(len(save.call_args.kwargs["user"]), 150)
        self.assertLessEqual(len(save.call_args.kwargs["message"]), 400)

    def test_a_name_too_long_to_sign_in_with_cannot_be_created(self):
        self.client("root").post("/users/create", data={"username": "A" * 151, "password": PASSWORD})
        self.assertEqual(len(db.list_users()), 3)


if __name__ == "__main__":
    unittest.main()
