"""
auth.py
-------
Session-based authentication and role-based access control (RBAC).

Deliberately NOT using Flask-Login here - this app is small enough that a
plain signed session cookie (Flask's built-in `session`) does the same job
with one less dependency. Passwords are hashed with werkzeug's security
helpers, which ship with Flask, so still zero extra installs.

Roles, from least to most privileged:
  Viewer   - can view dashboards/logs/alerts, nothing else
  Analyst  - Viewer + can triage alerts (status changes), manage IOCs/assets
  Admin    - Analyst + manage users, everything

On first run (empty users table), an "admin" account is created with a
random password, printed in the console and saved in the data folder - see
ensure_default_admin().
"""

from functools import wraps

import hashlib
import hmac
import os
import secrets
import threading
import time
from datetime import datetime, timedelta

from flask import current_app, session, redirect, url_for, request, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

import database as db
import paths

ROLE_RANK = {"Viewer": 1, "Analyst": 2, "Admin": 3}

MIN_PASSWORD_LENGTH = 8
MAX_USERNAME_LENGTH = 150

# What every older version gave its first admin. It is in the README of a
# public repository, so it is not a password.
PUBLISHED_PASSWORD = "admin123"


def _initial_password_file():
    return paths.data_path("initial_admin_password.txt")


def initial_password_pending():
    """True until the generated admin password has been changed."""
    return os.path.exists(_initial_password_file())


def ensure_default_admin():
    """Creates the starting accounts if no users exist yet.

    LOCAL / LAB (default): the admin password is SIEM_ADMIN_PASSWORD if you
    set one, otherwise a random one that is printed here and saved in the
    data folder until it is changed. It is never a fixed one: the server
    may be listening on the whole network, and whoever knew the published
    password could sign in before you did.

    PUBLIC DEMO (SIEM_PUBLIC_DEMO=1): the Admin password MUST come from the
    SIEM_ADMIN_PASSWORD environment variable and the app will not start
    without one. A separate 'demo' account is created at Viewer level,
    whose credentials are safe to publish on the login page: Viewer can
    read dashboards, logs and alerts but cannot triage, modify records, run
    SOAR actions, or manage users. Visitors get a real look at the tool
    without being able to alter what anyone else sees.

    An existing database whose admin still has the published password is
    treated like a first start, except that only that password changes.
    """
    first_start = db.count_users() == 0
    admin = db.get_user_by_username("admin")
    if not first_start and not (
            admin and check_password_hash(admin["password_hash"], PUBLISHED_PASSWORD)):
        return

    public_demo = os.environ.get("SIEM_PUBLIC_DEMO") == "1"
    password = os.environ.get("SIEM_ADMIN_PASSWORD", "")
    if public_demo and len(password) < 12:
        raise RuntimeError(
            "SIEM_PUBLIC_DEMO=1 requires SIEM_ADMIN_PASSWORD to be set to at "
            "least 12 characters. Refusing to start with a default or weak "
            "admin password on a publicly reachable deployment."
        )
    generated = password_problem(password) is not None
    if generated:
        password = secrets.token_urlsafe(16)
        paths.write_private(_initial_password_file(), password + "\n")

    if first_start:
        db.create_user("admin", generate_password_hash(password), role="Admin")
        if public_demo:
            demo_password = os.environ.get("SIEM_DEMO_PASSWORD", "demo")
            db.create_user("demo", generate_password_hash(demo_password), role="Viewer")
            print("[AUTH] Public demo mode: admin (from env) + read-only 'demo' account created.")
            return
    else:
        db.update_user_password(admin["id"], generate_password_hash(password))

    print("=" * 70)
    print("[AUTH] No users existed - created the admin account." if first_start else
          f"[AUTH] The admin password was still {PUBLISHED_PASSWORD}, which is public. It has a new one.")
    if generated:
        print(f"       username: admin   password: {password}")
        print(f"       Also in {_initial_password_file()} until you change it (My Account page).")
    else:
        print("       username: admin   password: the one in SIEM_ADMIN_PASSWORD")
    print("=" * 70)


def password_problem(password):
    """Why this can't be a new password, or None if it can."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if password == PUBLISHED_PASSWORD:
        return f"{PUBLISHED_PASSWORD} is the old published default. Choose another password."
    return None


def set_password(user, new_password):
    """Signs out every session of that user - see current_user()."""
    db.update_user_password(user["id"], generate_password_hash(new_password))
    if user["username"] == "admin" and initial_password_pending():
        os.remove(_initial_password_file())


# Checked when the user does not exist, so that the answer takes as long as
# for one who does and does not give the name away.
_NOBODY = generate_password_hash(secrets.token_hex(16))


def verify_login(username, password):
    user = db.get_user_by_username(username)
    if check_password_hash(user["password_hash"] if user else _NOBODY, password) and user:
        return user
    return None


# The limits are counted from the attempts already recorded. Without this,
# fifty parallel requests all pass the check before the first failure is
# written. (It also keeps them from all hashing at once, 32 MB each.)
_attempt_lock = threading.Lock()


def attempt_login(username, password, ip, lockable=True):
    """One password guess, within the limits. Returns (user, None), or
    (None, reason) with reason "address", "locked" or "wrong".

    A refused attempt is not recorded as a failure: the limits are sliding
    windows, and counting refusals would keep them closed for as long as
    anybody keeps trying."""
    with _attempt_lock:
        # The address check runs FIRST. A spraying attacker cycles usernames
        # precisely so no single account ever locks, so checking the username
        # first would let every attempt through.
        if ip and db.is_ip_rate_limited(ip):
            return None, "address"
        if username and lockable and _is_locked(username, ip):
            return None, "locked"
        user = verify_login(username, password)
        if username:
            db.record_login_attempt(username, ip, user is not None)
        return user, None if user else "wrong"


def _is_locked(username, ip):
    """The per-username lockout, except for an address this user has signed
    in from before: there only the failures from that address count. Five
    wrong passwords from anywhere would otherwise keep the real admin out
    of the SIEM in the middle of an attack."""
    if not db.is_username_locked(username):
        return False
    since = (datetime.utcnow() - timedelta(minutes=db.LOGIN_LOCKOUT_WINDOW_MINUTES)).isoformat()
    conn = db.get_connection()
    try:
        known, failures = conn.execute(
            "SELECT TOTAL(success), TOTAL(success = 0 AND timestamp >= ?) "
            "FROM login_attempts WHERE username = ? AND ip = ?", (since, username, ip)).fetchone()
    finally:
        conn.close()
    return not known or failures >= db.LOGIN_LOCKOUT_THRESHOLD


# Sessions closed by a logout, with the time their eight hours are over
# anyway. The cookie is signed but lives in the browser, so clearing it
# there does nothing to a copy. Kept in memory: a restart forgets it, and
# a copied cookie then works again until those eight hours are over.
_ended_sessions = {}


def _password_stamp(user):
    """Changes whenever the password does. Keyed, because anyone holding
    the cookie can read what is inside it."""
    return hmac.new(current_app.secret_key.encode(), user["password_hash"].encode(),
                    hashlib.sha256).hexdigest()


def start_session(user):
    """The only way a session begins, and begins again after the user's own
    password change."""
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["stamp"] = _password_stamp(user)
    session["sid"] = secrets.token_hex(16)
    session["started"] = int(time.time())


def _session_lifetime():
    return current_app.permanent_session_lifetime.total_seconds()


def end_session():
    now = time.time()
    for sid in [s for s, over in list(_ended_sessions.items()) if over < now]:
        _ended_sessions.pop(sid, None)
    if "sid" in session:
        _ended_sessions[session["sid"]] = now + _session_lifetime()
    session.clear()


def current_user():
    """The signed-in user as the database has them NOW, or None. The cookie
    only says who signed in and when: a user who has been deleted, or whose
    password has changed since, is signed out, and the role comes from the
    database, so a lower role applies at once."""
    if "user_id" not in session:
        return None
    user = db.get_user_by_id(session["user_id"])
    if (user is None
            or session.get("sid") in _ended_sessions
            or time.time() - session.get("started", 0) > _session_lifetime()
            or not hmac.compare_digest(session.get("stamp", ""), _password_stamp(user))):
        session.clear()
        return None
    if session.get("role") != user["role"]:
        session["role"] = user["role"]   # the templates read it from here
    return user


def _is_api_request():
    return request.path.startswith("/api/")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            if _is_api_request():
                return jsonify({"error": "login required"}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def role_required(min_role):
    """@role_required('Analyst') allows Analyst and Admin, blocks Viewer."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                if _is_api_request():
                    return jsonify({"error": "login required"}), 401
                return redirect(url_for("login", next=request.path))
            if ROLE_RANK.get(user["role"], 0) < ROLE_RANK.get(min_role, 99):
                if _is_api_request():
                    return jsonify({"error": f"requires {min_role} role or higher"}), 403
                flash(f"That action requires the '{min_role}' role or higher.", "error")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator
