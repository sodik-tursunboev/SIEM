"""Search and hunting-query regression tests."""
import unittest

import database as db
import query_lang
from test_data_store import TempDatabase


class SearchTests(TempDatabase):
    def users(self, **filters):
        return {row["user"] for row in db.search_logs(**filters)[0]}

    def test_negative_limit_is_not_unlimited(self):
        for _ in range(3):
            self.add_log()
        self.assertEqual(db.search_logs(limit=-1)[0], [])
        db.insert_alert({"timestamp": "2026-01-01", "rule_name": "r", "severity": "Low", "description": "",
                         "related_user": "", "related_ip": "", "log_id": 1})
        self.assertEqual(db.search_alerts(limit=-1)[0], [])

    def test_only_the_star_is_a_wildcard(self):
        for user in ("svc_backup", "svcadmin", "svc_"):
            self.add_log(user=user)
        self.assertEqual(self.users(query="username:svc_*"), {"svc_backup", "svc_"})
        self.assertEqual(self.users(query="username:SVC*"), {"svc_backup", "svcadmin", "svc_"})
        self.assertEqual(self.users(query="username:*%*"), set())
        self.assertEqual(self.users(search="svc_"), {"svc_backup", "svc_"})
        self.assertEqual(self.users(search="%"), set())

    def test_ioc_search_is_literal(self):
        self.add_log(message="certutil http://bad-host/")
        self.add_log(message=r"C:\temp\100%_done")
        self.assertEqual(db.search_iocs_in_logs("bad_host"), [])
        self.assertEqual(len(db.search_iocs_in_logs(r"temp\100%_")), 1)

    def test_values_cannot_leave_their_condition(self):
        self.add_log(user="bob")
        for query in ("username:' OR 1=1 --", 'username:"x\' OR \'1\'=\'1"', "username:x) OR (1=1", r"username:x\*"):
            try:
                self.assertEqual(db.search_logs(query=query)[1], 0, query)
            except query_lang.QueryError:
                pass
        # The other filters still apply to both sides of an OR.
        self.assertEqual(db.search_logs(host="PC2", query="username:x OR username:bob")[1], 0)

    def test_oversized_queries_are_refused_with_a_message(self):
        for query in ("eventid:99999999999999999999", " OR ".join(["host:*a*"] * 1200)):
            with self.assertRaises(query_lang.QueryError):
                db.search_logs(query=query)
        db.search_logs(query=" OR ".join(["host:*a*"] * query_lang.MAX_CONDITIONS))


class BasRunTests(TempDatabase):
    def test_a_finished_run_cannot_be_ended_again(self):
        run = db.create_bas_test_run("T1490", "", "test", "", "PC1")
        db.end_bas_test_run(run)
        conn = db.get_connection()
        conn.execute("UPDATE bas_test_runs SET status = 'Missed'")
        conn.commit()
        conn.close()
        log = self.add_log()
        db.insert_alert({"timestamp": db.datetime.utcnow().isoformat(), "rule_name": "r", "severity": "High",
                         "description": "", "related_user": "", "related_ip": "", "log_id": log, "mitre_id": "T1490"})
        db.end_bas_test_run(run)
        self.assertEqual(db.score_bas_test_run(run)["status"], "Missed")


if __name__ == "__main__":
    unittest.main()
