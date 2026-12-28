"""Tests of the saved hunting queries."""
import unittest

from flask import Flask

import database as db
import saved_queries
from test_data_store import TempDatabase


class SavedQueryTests(TempDatabase):
    def save(self, body):
        app = Flask("test")
        app.secret_key = "test"
        with app.test_request_context(json=body):
            # __wrapped__ is the view without the login check.
            return app.make_response(saved_queries.api_create_saved_query.__wrapped__()).status_code

    def test_a_malformed_request_is_refused_not_an_error(self):
        for body in ([1], "x", None, {"name": 5, "query_text": "user:bob"}, {"name": "x", "query_text": ["a"]},
                     {"name": " ", "query_text": "user:bob"}):
            self.assertEqual(self.save(body), 400, body)
        self.assertEqual(db.list_saved_queries(), [])

    def test_a_query_is_saved(self):
        self.assertEqual(self.save({"name": " Bob ", "query_text": "user:bob"}), 200)
        self.assertEqual([(q["name"], q["query_text"]) for q in db.list_saved_queries()], [("Bob", "user:bob")])


if __name__ == "__main__":
    unittest.main()
