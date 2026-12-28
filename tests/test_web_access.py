"""Who can reach which route, and what ends a session."""
import time
import unittest
from unittest.mock import patch

from web_base import PASSWORD, PASSWORD_HASH, WebTestCase, auth, db, siem

# Every route the app registers, with the least role that may use it.
# "public" needs nothing, "key" needs the forwarder key instead of a login.
# A new route fails test_every_route_is_listed until somebody decides its role.
ROUTES = {
    ("GET", "/static/<path:filename>"): "public",
    ("GET", "/login"): "public",
    ("POST", "/login"): "public",
    ("GET", "/logout"): "public",
    ("GET", "/api/ingest/ping"): "key",
    ("POST", "/api/ingest/event"): "key",
    ("POST", "/api/bas/test-run/start"): "key",
    ("POST", "/api/bas/test-run/<int:run_id>/end"): "key",
    ("GET", "/"): "Viewer",
    ("GET", "/hunting"): "Viewer",
    ("GET", "/heatmap"): "Viewer",
    ("GET", "/assets"): "Viewer",
    ("GET", "/timeline"): "Viewer",
    ("GET", "/iocs"): "Viewer",
    ("GET", "/risk"): "Viewer",
    ("GET", "/ai-summary"): "Viewer",
    ("GET", "/sigma"): "Viewer",
    ("GET", "/soar"): "Viewer",
    ("GET", "/rules"): "Viewer",
    ("GET", "/cases"): "Viewer",
    ("GET", "/cases/<case_number>"): "Viewer",
    ("GET", "/chains"): "Viewer",
    ("GET", "/bas"): "Viewer",
    ("GET", "/account"): "Viewer",
    ("POST", "/account"): "Viewer",      # own password only
    ("GET", "/api/stats"): "Viewer",
    ("GET", "/api/logs"): "Viewer",
    ("GET", "/api/alerts"): "Viewer",
    ("GET", "/api/alerts/export.csv"): "Viewer",
    ("GET", "/api/logs/export.csv"): "Viewer",
    ("GET", "/api/report/<period>"): "Viewer",
    ("GET", "/api/iocs"): "Viewer",
    ("GET", "/api/iocs/search"): "Viewer",
    ("GET", "/api/assets"): "Viewer",
    ("GET", "/api/risk"): "Viewer",
    ("GET", "/api/timeline"): "Viewer",
    ("GET", "/api/mitre-matrix"): "Viewer",
    ("GET", "/api/sigma"): "Viewer",
    ("GET", "/api/soar/actions"): "Viewer",
    ("GET", "/api/soar/playbooks"): "Viewer",
    ("GET", "/api/rules"): "Viewer",
    ("GET", "/api/cases"): "Viewer",
    ("GET", "/api/cases/<case_number>"): "Viewer",
    ("GET", "/api/cases/assignable-users"): "Viewer",
    ("GET", "/api/saved-queries"): "Viewer",
    ("GET", "/api/chains"): "Viewer",
    ("GET", "/api/chains/<int:chain_id>"): "Viewer",
    ("GET", "/api/bas/runs"): "Viewer",
    ("GET", "/api/bas/coverage"): "Viewer",
    ("GET", "/api/ai-summary"): "Analyst",
    ("POST", "/api/alerts/<int:alert_id>/status"): "Analyst",
    ("POST", "/api/iocs"): "Analyst",
    ("POST", "/api/iocs/<int:ioc_id>/delete"): "Analyst",
    ("POST", "/api/assets/<hostname>"): "Analyst",
    ("POST", "/api/sigma"): "Analyst",
    ("POST", "/api/sigma/<path:filename>/delete"): "Analyst",
    ("POST", "/api/soar/actions/<int:action_id>/approve"): "Analyst",
    ("POST", "/api/soar/actions/<int:action_id>/reject"): "Analyst",
    ("POST", "/api/rules/<rule_key>/toggle"): "Analyst",
    ("POST", "/api/cases"): "Analyst",
    ("POST", "/api/cases/<case_number>/update"): "Analyst",
    ("POST", "/api/cases/<case_number>/notes"): "Analyst",
    ("POST", "/api/cases/<case_number>/evidence"): "Analyst",
    ("POST", "/api/saved-queries"): "Analyst",
    ("POST", "/api/saved-queries/<int:query_id>/delete"): "Analyst",
    ("POST", "/api/chains/<int:chain_id>/dismiss"): "Analyst",
    ("POST", "/api/chains/<int:chain_id>/create-case"): "Analyst",
    ("POST", "/api/bas/rescore"): "Analyst",
    ("GET", "/users"): "Admin",
    ("POST", "/users/create"): "Admin",
    ("POST", "/users/<int:user_id>/delete"): "Admin",
    ("POST", "/users/<int:user_id>/reset-password"): "Admin",
}

RANK = {"Viewer": 1, "Analyst": 2, "Admin": 3}


def registered_routes():
    for rule in siem.app.url_map.iter_rules():
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            yield method, rule.rule


def concrete(rule):
    out = rule
    for part, value in (("<int:run_id>", "1"), ("<int:alert_id>", "1"), ("<int:ioc_id>", "1"),
                        ("<int:action_id>", "1"), ("<int:query_id>", "1"), ("<int:chain_id>", "1"),
                        ("<int:user_id>", "1"), ("<path:filename>", "x.yml"), ("<case_number>", "INC-001"),
                        ("<rule_key>", "x"), ("<hostname>", "x"), ("<period>", "never")):
        out = out.replace(part, value)
    assert "<" not in out, out
    return out


class RouteTable(WebTestCase):
    def refused(self, response, path):
        """401/403 from the API, a redirect away from a page."""
        if path.startswith("/api/"):
            return response.status_code in (401, 403)
        return response.status_code == 302

    def test_every_route_is_listed(self):
        self.assertEqual(set(registered_routes()), set(ROUTES))

    def test_anonymous_reaches_only_the_public_routes(self):
        for (method, rule), need in ROUTES.items():
            if need == "public":
                continue
            with self.subTest(method=method, rule=rule):
                path = concrete(rule)
                response = self.client().open(path, method=method, json={} if method == "POST" else None)
                self.assertTrue(self.refused(response, path), response.status)
                if response.status_code == 302:
                    self.assertTrue(response.location.startswith("/login?"), response.location)

    def test_each_role_stops_below_its_level(self):
        for name, role in (("vic", "Viewer"), ("ana", "Analyst")):
            client = self.client(name)
            for (method, rule), need in ROUTES.items():
                if RANK.get(need, 0) <= RANK[role]:
                    continue
                with self.subTest(role=role, method=method, rule=rule):
                    path = concrete(rule)
                    response = client.open(path, method=method, json={} if method == "POST" else None)
                    self.assertTrue(self.refused(response, path), response.status)

    def test_a_viewer_can_change_nothing(self):
        """The same thing from the other side: the tables are untouched."""
        db.create_case("t", "d", "Low", None, "root")
        db.add_ioc("203.0.113.9", "ip", "", "root")
        db.create_saved_query("q", "user:x", "root")
        before = self.dump()
        client = self.client("vic")
        for (method, rule), need in ROUTES.items():
            if method == "POST" and RANK.get(need, 0) > 1:
                client.post(concrete(rule), json={
                    "status": "Closed", "indicator": "x", "title": "x", "note_text": "x",
                    "description": "x", "name": "x", "query_text": "x", "yaml": "title: x"})
        self.assertEqual(self.dump(), before)

    @staticmethod
    def dump():
        conn = db.get_connection()
        try:
            tables = ("users", "cases", "case_notes", "case_evidence", "iocs", "saved_queries",
                      "asset_meta", "soar_actions", "rule_registry", "attack_chains", "alerts")
            return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")] for t in tables}
        finally:
            conn.close()


class SessionEnds(WebTestCase):
    def alive(self, client):
        return client.get("/api/stats").status_code == 200

    def test_deleting_a_user_ends_their_session(self):
        victim = self.client("ana")
        self.assertTrue(self.alive(victim))
        self.client("root").post(f"/users/{self.user_id('ana')}/delete")
        self.assertFalse(self.alive(victim))
        self.assertEqual(victim.post("/api/iocs", json={"indicator": "x"}).status_code, 401)
        self.assertEqual(db.list_iocs(), [])

    def test_a_lower_role_applies_to_the_open_session(self):
        client = self.client("root")
        self.assertEqual(client.get("/users").status_code, 200)
        conn = db.get_connection()
        conn.execute("UPDATE users SET role = 'Viewer' WHERE username = 'root'")
        conn.commit()
        conn.close()
        self.assertEqual(client.get("/users").status_code, 302)
        self.assertNotIn(b'href="/users"', client.get("/").data)
        self.assertEqual(client.post("/api/iocs", json={"indicator": "x"}).status_code, 403)

    def test_an_admin_reset_ends_that_users_sessions(self):
        victim = self.client("ana")
        self.client("root").post(f"/users/{self.user_id('ana')}/reset-password",
                                 data={"new_password": "another good one"})
        self.assertFalse(self.alive(victim))

    def test_changing_my_password_keeps_me_in_and_ends_the_other_session(self):
        here, elsewhere = self.client("ana"), self.client("ana")
        here.post("/account", data={"current_password": PASSWORD, "new_password": "another good one",
                                    "confirm_password": "another good one"})
        self.assertTrue(self.alive(here))
        self.assertFalse(self.alive(elsewhere))

    def test_an_admin_resetting_their_own_password_stays_in(self):
        client = self.client("root")
        client.post(f"/users/{self.user_id('root')}/reset-password", data={"new_password": "another good one"})
        self.assertTrue(self.alive(client))

    def test_a_copied_cookie_dies_at_logout(self):
        client = self.client("ana")
        stolen = client.get_cookie("session").value
        client.get("/logout")
        thief = self.client()
        thief.set_cookie("session", stolen)
        self.assertFalse(self.alive(thief))

    def test_the_eight_hours_do_not_restart_on_activity(self):
        client = self.client("ana")
        start = time.time()
        for hours, alive in ((5, True), (7.9, True), (8.1, False)):
            with patch("time.time", return_value=start + hours * 3600):
                # A flash message rewrites the cookie, which used to restart its clock.
                client.post("/account", data={"current_password": PASSWORD, "new_password": "x",
                                              "confirm_password": "x"})
                self.assertEqual(self.alive(client), alive, f"after {hours} h")

    def test_login_starts_a_clean_session(self):
        client = self.client()
        with client.session_transaction() as session:
            session["planted"] = "x"
        client.post("/login", data={"username": "ana", "password": PASSWORD})
        with client.session_transaction() as session:
            self.assertNotIn("planted", session)


if __name__ == "__main__":
    unittest.main()
