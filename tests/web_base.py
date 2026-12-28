"""Shared set-up for the web tests: the real Flask app on a throwaway database."""
import os
import tempfile
import unittest

try:
    import reportlab  # noqa: F401  (app.py needs it through report.py)
except ImportError:
    raise unittest.SkipTest("reportlab is not installed (pip install -r requirements.txt)")

# Has to be set before app.py is imported: it creates its key file on import.
_DATA = tempfile.TemporaryDirectory(prefix="siem-web-test-")
os.environ["SIEM_DATA_DIR"] = _DATA.name

import app as siem  # noqa: E402
import auth  # noqa: E402
import database as db  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

PASSWORD = "correct horse battery"
# One cheap hash for every test account keeps the suite fast.
PASSWORD_HASH = generate_password_hash(PASSWORD, method="pbkdf2:sha256:1000")


class WebTestCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="siem-db-")
        self.addCleanup(folder.cleanup)
        previous = db.DB_PATH
        self.addCleanup(setattr, db, "DB_PATH", previous)
        db.DB_PATH = os.path.join(folder.name, "siem.db")
        db.init_db()
        siem._refusals_reported.clear()
        for name, role in (("root", "Admin"), ("ana", "Analyst"), ("vic", "Viewer")):
            db.create_user(name, PASSWORD_HASH, role)

    def client(self, username=None, password=PASSWORD, ip="192.0.2.10"):
        client = siem.app.test_client()
        client.environ_base["REMOTE_ADDR"] = ip
        if username:
            response = client.post("/login", data={"username": username, "password": password})
            self.assertEqual(response.status_code, 302, "test login failed")
        return client

    def user_id(self, username):
        return db.get_user_by_username(username)["id"]
