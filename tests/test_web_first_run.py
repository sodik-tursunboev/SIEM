"""First start, stored secrets and password rules."""
import contextlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from web_base import PASSWORD, WebTestCase, auth, db, siem
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FirstStart(WebTestCase):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory(prefix="siem-first-")
        self.addCleanup(folder.cleanup)
        self.data = folder.name
        environment = patch.dict(os.environ, {"SIEM_DATA_DIR": self.data})
        environment.start()
        self.addCleanup(environment.stop)
        for name in ("SIEM_ADMIN_PASSWORD", "SIEM_PUBLIC_DEMO", "SIEM_DEMO_PASSWORD"):
            os.environ.pop(name, None)
        self.sql("DELETE FROM users")

    def sql(self, statement, *values):
        conn = db.get_connection()
        conn.execute(statement, values)
        conn.commit()
        conn.close()

    def start(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            auth.ensure_default_admin()
        return out.getvalue()

    def saved(self):
        with open(os.path.join(self.data, "initial_admin_password.txt")) as f:
            return f.read().strip()

    def login(self, password):
        return self.client().post("/login", data={"username": "admin", "password": password}).status_code == 302

    def test_the_published_password_never_works(self):
        printed = self.start()
        self.assertFalse(self.login("admin123"))
        self.assertTrue(self.login(self.saved()))
        self.assertIn(self.saved(), printed)
        self.assertGreaterEqual(len(self.saved()), 16)

    def test_an_old_install_still_on_the_published_password_gets_a_new_one(self):
        db.create_user("admin", generate_password_hash("admin123"), "Admin")
        db.create_user("ana", generate_password_hash(PASSWORD), "Analyst")
        old_session = self.client("admin", "admin123")
        self.start()
        self.assertFalse(self.login("admin123"))
        self.assertTrue(self.login(self.saved()))
        self.assertEqual(old_session.get("/api/stats").status_code, 401)
        self.client("ana")   # everyone else is left alone

    def test_a_changed_password_is_left_alone(self):
        db.create_user("admin", generate_password_hash(PASSWORD), "Admin")
        self.assertEqual(self.start(), "")
        self.assertTrue(self.login(PASSWORD))

    def test_password_from_the_environment(self):
        os.environ["SIEM_ADMIN_PASSWORD"] = "chosen by the owner"
        printed = self.start()
        self.assertTrue(self.login("chosen by the owner"))
        self.assertNotIn("chosen by the owner", printed)
        self.assertEqual(os.listdir(self.data), [])

    def test_the_environment_cannot_bring_the_published_password_back(self):
        os.environ["SIEM_ADMIN_PASSWORD"] = "admin123"
        self.start()
        self.assertFalse(self.login("admin123"))

    def test_public_demo_refuses_an_old_database_with_the_published_password(self):
        db.create_user("admin", generate_password_hash("admin123"), "Admin")
        os.environ["SIEM_PUBLIC_DEMO"] = "1"
        with self.assertRaises(RuntimeError):
            self.start()
        os.environ["SIEM_ADMIN_PASSWORD"] = "chosen by the owner"
        self.start()
        self.assertFalse(self.login("admin123"))
        self.assertTrue(self.login("chosen by the owner"))

    def test_the_saved_password_goes_away_once_it_is_changed(self):
        self.start()
        page = self.client().get("/login").get_data(as_text=True)
        self.assertNotIn("admin123", page)
        self.assertIn("initial_admin_password.txt", page)
        client = self.client("admin", self.saved())
        client.post("/account", data={"current_password": self.saved(), "new_password": "another good one",
                                      "confirm_password": "another good one"})
        self.assertEqual(os.listdir(self.data), [])
        self.assertNotIn("initial_admin_password.txt", self.client().get("/login").get_data(as_text=True))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_the_saved_password_is_private(self):
        path = os.path.join(self.data, "initial_admin_password.txt")
        with open(path, "w"):
            pass
        os.chmod(path, 0o644)
        self.start()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


class PasswordRules(WebTestCase):
    def test_short_and_published_passwords_are_refused_everywhere(self):
        admin = self.client("root")
        for bad in ("abcd", "1234567", "admin123"):
            with self.subTest(password=bad):
                admin.post("/users/create", data={"username": "new", "password": bad, "role": "Admin"})
                self.assertIsNone(db.get_user_by_username("new"))
                admin.post(f"/users/{self.user_id('ana')}/reset-password", data={"new_password": bad})
                self.client("ana")
                self.client("ana").post("/account", data={"current_password": PASSWORD, "new_password": bad,
                                                          "confirm_password": bad})
                self.client("ana")

    def test_a_new_user_starts_as_viewer_unless_chosen(self):
        page = self.client("root").get("/users").get_data(as_text=True)
        self.assertNotIn("<option selected>Admin", page)

    def test_the_shared_demo_password_cannot_be_changed_by_a_visitor(self):
        db.create_user("demo", generate_password_hash("demo"), "Viewer")
        with patch.object(siem, "PUBLIC_DEMO", True):
            self.client("demo", "demo").post("/account", data={
                "current_password": "demo", "new_password": "mine now, all of it",
                "confirm_password": "mine now, all of it"})
            self.client("demo", "demo")


class StoredSecrets(unittest.TestCase):
    def run_app(self, data, code="import app; print('KEY=' + app.app.secret_key)", **environment):
        result = subprocess.run(
            [sys.executable, "-W", "ignore", "-c", code], cwd=ROOT, text=True, capture_output=True, timeout=60,
            env={**os.environ, "SIEM_DATA_DIR": data, **environment})
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.split("KEY=")[-1].strip()

    def test_session_key_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as data:
            self.assertEqual(self.run_app(data), self.run_app(data))

    def test_the_proxy_header_counts_only_when_asked_for(self):
        code = ("import app, auth\n"
                "auth.attempt_login = lambda name, password, ip, **_: print('KEY=' + ip) or (None, None)\n"
                "app.app.test_client().post('/login', headers={'X-Forwarded-For': '203.0.113.66, 203.0.113.7'})")
        with tempfile.TemporaryDirectory() as data:
            self.assertEqual(self.run_app(data, code), "127.0.0.1")
            # The last entry is the proxy's own; the first is whatever the client sent.
            self.assertEqual(self.run_app(data, code, SIEM_TRUSTED_PROXY="1"), "203.0.113.7")

    def test_the_documented_address_setting_works_from_source_too(self):
        code = ("import flask, runpy, threading\n"
                "threading.Thread.start = lambda self: None\n"
                "flask.Flask.run = lambda self, host, port, debug: print(f'KEY={host} {port} {debug}')\n"
                "runpy.run_path('app.py', run_name='__main__')")
        with tempfile.TemporaryDirectory() as data:
            self.assertEqual(self.run_app(data, code, SIEM_HOST="0.0.0.0", SIEM_PORT="5001"), "0.0.0.0 5001 False")
            # and without it only this computer can reach the login page
            self.assertEqual(self.run_app(data, code, SIEM_HOST=""), "127.0.0.1 5000 False")

    def test_the_syslog_port_is_opened_with_the_rest(self):
        code = ("import socket, syslog_listener as s\n"
                "class Socket:\n"
                "    def __init__(self, *a): pass\n"
                "    def bind(self, address): print('KEY=' + address[0]); raise SystemExit\n"
                "socket.socket = Socket\n"
                "s.run_syslog_listener()")
        with tempfile.TemporaryDirectory() as data:
            for host, own, expected in (("", "", "127.0.0.1"), ("0.0.0.0", "", "0.0.0.0"),
                                        ("0.0.0.0", "127.0.0.1", "127.0.0.1"), ("", "0.0.0.0", "0.0.0.0")):
                with self.subTest(host=host, own=own):
                    self.assertEqual(self.run_app(data, code, SIEM_HOST=host, SIEM_SYSLOG_BIND=own), expected)

    def test_an_open_unencrypted_siem_says_so(self):
        code = "import paths; print('KEY=' + paths.exposure_note())"
        with tempfile.TemporaryDirectory() as data:
            self.assertIn("Only this computer", self.run_app(data, code, SIEM_HOST=""))
            self.assertIn("WARNING", self.run_app(data, code, SIEM_HOST="0.0.0.0", SIEM_HTTPS=""))
            self.assertNotIn("WARNING", self.run_app(data, code, SIEM_HOST="0.0.0.0", SIEM_HTTPS="1"))

    def test_the_build_script_asks_for_the_patched_packager(self):
        """Unquoted, cmd.exe reads ">" as "write the output to a file"."""
        with open(os.path.join(ROOT, "build.bat")) as f:
            for line in f:
                if not line.startswith(("REM", "echo")):
                    self.assertNotIn(">", "".join(line.split('"')[::2]), line)

    def test_a_cut_short_session_key_is_replaced(self):
        for left in ("", "ab12"):
            with self.subTest(left=left), tempfile.TemporaryDirectory() as data:
                with open(os.path.join(data, "instance_secret.key"), "w") as f:
                    f.write(left)
                self.assertGreaterEqual(len(self.run_app(data)), 64)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_other_users_of_the_machine_cannot_read_the_session_key(self):
        with tempfile.TemporaryDirectory() as data:
            self.run_app(data)
            key = os.path.join(data, "instance_secret.key")
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
            os.chmod(key, 0o644)   # as an older version left it
            self.run_app(data)
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)

    @unittest.skipIf(os.name == "nt" or sys.platform == "darwin", "Linux default folder")
    def test_the_default_data_folder_is_private(self):
        with tempfile.TemporaryDirectory() as home:
            code = "import paths; print('KEY=' + paths.data_dir())"
            environment = {"HOME": home, "SIEM_DATA_DIR": ""}
            folder = self.run_app("", code, **environment)
            self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o700)
            os.chmod(folder, 0o755)   # as an older version left it
            self.run_app("", code, **environment)
            self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
