"""
app.py
------
The web server. Serves the SOC dashboard and several other pages (threat
hunting, MITRE heatmap, asset inventory, attack timelines, IOC watchlist,
user management), plus the JSON API endpoints their JavaScript calls.

Also serves on-demand PDF reports, runs a background scheduler that
auto-generates daily/weekly reports, starts the syslog listener, and
(if configured) emails on Critical alerts.

Run: python app.py
Then open: http://127.0.0.1:5000
First login: username "admin" with the password printed at the first start
(also saved in the data folder until you change it under My Account).
"""

import os
import re
import csv
import io
import secrets
import threading
import time as time_module
from datetime import datetime, timedelta
from urllib.parse import urlsplit
from flask import (
    Flask, render_template, jsonify, send_file, abort, request, Response,
    session, redirect, url_for, flash, make_response,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash

import database as db
import collector
import rules
import report
import sigma_rules
import soar
import ai_summary
import ingest
import query_lang
import rule_management
import cases
import saved_queries
import correlation
import bas
import auth
import syslog_listener

import paths

# Flask defaults to looking for templates/ and static/ next to this file.
# Inside a PyInstaller bundle those folders are unpacked into a temp
# directory instead, so the paths must be resolved explicitly or every
# page returns TemplateNotFound and every stylesheet 404s. Running from
# source this resolves to exactly the same folders as before.
app = Flask(
    __name__,
    template_folder=paths.resource_path("templates"),
    static_folder=paths.resource_path("static"),
)
app.register_blueprint(ai_summary.bp)
app.register_blueprint(sigma_rules.bp)
app.register_blueprint(soar.bp)
app.register_blueprint(rule_management.bp)
app.register_blueprint(cases.bp)
app.register_blueprint(saved_queries.bp)
app.register_blueprint(correlation.bp)
app.register_blueprint(bas.bp)

# The ingest endpoint accepts events from remote forwarders. In the
# public demo it is NOT registered at all - not merely locked down.
# Reasoning: its only auth is a shared secret in a plaintext header, and
# a publicly reachable /api/ingest/event is an open invitation to inject
# fabricated alerts into the demo everyone is looking at. Removing the
# route entirely means there is no endpoint to attack, no key to leak,
# and no rate limit to tune. Local/lab runs register it as normal.
PUBLIC_DEMO = os.environ.get("SIEM_PUBLIC_DEMO") == "1"
if not PUBLIC_DEMO:
    app.register_blueprint(ingest.bp)

# Persist the session-signing secret across restarts (in a gitignored-style
# local file) so people don't get logged out every time the app restarts.
# Whoever can read it can sign themselves in as anyone, so it is written for
# this user only - again on every start, for a file an older version left
# readable. A key cut short by a full disk or a crash is replaced.
_SECRET_PATH = paths.data_path("instance_secret.key")
_secret = ""
if os.path.exists(_SECRET_PATH):
    with open(_SECRET_PATH, "r") as f:
        _secret = f.read().strip()
if len(_secret) < 32:
    _secret = secrets.token_hex(32)
paths.write_private(_SECRET_PATH, _secret)
app.secret_key = _secret


# ---------------------------------------------------------------------
# Behind a reverse proxy
# ---------------------------------------------------------------------
# There every request comes from the proxy's address, so fifteen wrong
# passwords from anybody would close the login for everybody. Set
# SIEM_TRUSTED_PROXY=1 to use the address that ONE proxy in front reports.
# Off by default: without a proxy the client writes that header itself.
if os.environ.get("SIEM_TRUSTED_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)


# ---------------------------------------------------------------------
# Session cookie hardening
# ---------------------------------------------------------------------
# HTTPONLY blocks JavaScript from reading the session cookie, so an XSS
# bug can't be escalated into session theft. SAMESITE=Lax stops the
# cookie riding along on cross-site POSTs (CSRF). SECURE is read from an
# env var rather than hardcoded True, because this lab runs over plain
# HTTP - setting it True here would silently break login locally. Flip
# SIEM_HTTPS=1 the moment this sits behind TLS.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SIEM_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    # Without it a request may be as large as the sender likes. Nothing this
    # app accepts comes near (launcher.py gives waitress the same limit).
    MAX_CONTENT_LENGTH=paths.MAX_REQUEST_BYTES,
)


@app.before_request
def _refuse_other_sites():
    """The rest of the CSRF defence. SameSite=Lax compares the site, and a
    site has no port: a page of any other web app on this machine
    (http://127.0.0.1:8080) counts as ours, and approving a SOAR action or
    creating a user takes nothing but a plain form. Browsers send Origin
    with every POST. Forwarders and scripts send none, and no cookie."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    origin = request.headers.get("Origin")
    if origin is not None and urlsplit(origin).netloc != request.host:
        return jsonify({"error": "request came from another site"}), 403


@app.before_request
def _no_forwarder_key_in_the_demo():
    """The BAS runner's two routes take the ingest key as well."""
    if PUBLIC_DEMO and request.endpoint in ("bas.api_start_test_run", "bas.api_end_test_run"):
        abort(404)


@app.after_request
def _security_headers(resp):
    """Defence-in-depth response headers applied to every route."""
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    # Not "no-referrer": with that, browsers send "Origin: null" with our own
    # forms, and _refuse_other_sites() could not tell them from anyone's.
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    # KNOWN LIMITATION: 'unsafe-inline' is present on script-src because
    # all 18 templates carry inline <script> blocks - removing it blocks
    # every page's JavaScript. That weakens CSP's XSS containment, so it
    # is deliberate and documented rather than quietly ignored. Proper fix
    # is per-request nonces (see README hardening notes). The other
    # directives still hold: no external script origins, no framing, no
    # object/embed, base-uri locked.
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    # Otherwise the back button shows the logs again after a logout.
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    if os.environ.get("SIEM_HTTPS") == "1":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


# ---------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------

def _page_after_login(target):
    """`next` comes from the address bar, so it may only name a page of this
    site. Browsers read "//host" and "/\\host" as another site, and drop
    tabs and line breaks before they look."""
    if (not target or not target.startswith("/") or target.startswith("//")
            or "\\" in target or any(ord(c) < 32 for c in target)):
        return url_for("dashboard")
    return target


# Which refused logins were reported, and when.
_refusals_reported = {}


def _report_refused_login(*who, **event):
    """Once a minute for the same address (and account). Anybody can send
    refused logins as fast as the network allows, and each event is stored,
    run through every rule and raises another Critical alert - and an email."""
    now = time_module.monotonic()
    if now - _refusals_reported.get(who, float("-inf")) < 60:
        return
    if len(_refusals_reported) > 1000:
        _refusals_reported.clear()
    _refusals_reported[who] = now
    collector.save_event(source="SIEM", event_id=rules.EVENT_SIEM_LOGIN_FAILED, host="mini-siem", **event)


def _login_page():
    return render_template("login.html", initial_password=auth.initial_password_pending())


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Cut, because every failed name is stored several times over.
        username = request.form.get("username", "").strip()[:auth.MAX_USERNAME_LENGTH]
        password = request.form.get("password", "")
        client_ip = request.remote_addr or ""

        # The demo password is public, so locking that name protects nothing
        # and lets one visitor keep out all the others.
        user, refused = auth.attempt_login(username, password, client_ip,
                                           lockable=not (PUBLIC_DEMO and username == "demo"))
        if user:
            auth.start_session(user)
            return redirect(_page_after_login(request.args.get("next")))

        # Every refusal feeds the SIEM's own detection pipeline, since someone
        # hammering its login is exactly the kind of thing worth an analyst
        # seeing.
        if refused == "address":
            _report_refused_login(
                client_ip, event_type="SIEM_LoginRateLimited", user=username, source_ip=client_ip,
                message=f"Login attempt from {client_ip} rejected - source address "
                        f"rate limited after repeated failures across accounts. "
                        f"Consistent with password spraying.",
            )
            flash("Too many failed attempts from this address. Try again in a few minutes.", "error")
            return _login_page()

        if refused == "locked":
            _report_refused_login(
                client_ip, username, event_type="SIEM_LoginAttemptWhileLocked", user=username, source_ip=client_ip,
                message=f"Login attempt for '{username}' rejected - account temporarily "
                        f"locked after repeated recent failures.",
            )
            flash(f"Too many failed attempts for '{username}'. Try again in a few minutes.", "error")
            return _login_page()

        # Failed login - goes through the same rules.evaluate() every other
        # log goes through, so rule_siem_login_brute_force can catch repeated
        # attempts and it shows up in the dashboard/alerts like any other
        # threat.
        if username:
            collector.save_event(
                source="SIEM", event_id=rules.EVENT_SIEM_LOGIN_FAILED, event_type="SIEM_FailedLogin",
                user=username, source_ip=client_ip, host="mini-siem",
                message=f"Failed login attempt for '{username}' against the SIEM's own web login.",
            )
        flash("Invalid username or password.", "error")
    return _login_page()


@app.route("/logout")
def logout():
    auth.end_session()
    return redirect(url_for("login"))


@app.context_processor
def inject_user():
    """Makes the logged-in user available in every template automatically."""
    return {"current_username": session.get("username"), "current_role": session.get("role")}


# ---------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------

@app.route("/")
@auth.login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/hunting")
@auth.login_required
def hunting():
    return render_template("hunting.html")


@app.route("/heatmap")
@auth.login_required
def heatmap():
    return render_template("heatmap.html")


@app.route("/assets")
@auth.login_required
def assets_page():
    return render_template("assets.html")


@app.route("/timeline")
@auth.login_required
def timeline_page():
    return render_template("timeline.html")


@app.route("/iocs")
@auth.login_required
def iocs_page():
    return render_template("iocs.html")


@app.route("/risk")
@auth.login_required
def risk_page():
    return render_template("risk.html")


@app.route("/users")
@auth.role_required("Admin")
def users_page():
    return render_template("users.html", users=db.list_users())


# ---------------------------------------------------------------------
# User management API (Admin only)
# ---------------------------------------------------------------------

@app.route("/users/create", methods=["POST"])
@auth.role_required("Admin")
def api_create_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "Viewer")
    if role not in ("Viewer", "Analyst", "Admin"):
        role = "Viewer"
    if not username or not password:
        flash("Username and password are required.", "error")
        return redirect(url_for("users_page"))
    problem = auth.password_problem(password)
    if problem:
        flash(problem, "error")
        return redirect(url_for("users_page"))
    if len(username) > auth.MAX_USERNAME_LENGTH:
        flash(f"Usernames can have {auth.MAX_USERNAME_LENGTH} characters at most.", "error")
        return redirect(url_for("users_page"))
    if db.get_user_by_username(username):
        flash(f"User '{username}' already exists.", "error")
        return redirect(url_for("users_page"))
    db.create_user(username, generate_password_hash(password), role)
    flash(f"User '{username}' created.", "ok")
    return redirect(url_for("users_page"))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@auth.role_required("Admin")
def api_delete_user(user_id):
    if user_id == session.get("user_id"):
        flash("You can't delete your own account while logged in as it.", "error")
        return redirect(url_for("users_page"))
    db.delete_user(user_id)
    flash("User deleted.", "ok")
    return redirect(url_for("users_page"))


@app.route("/users/<int:user_id>/reset-password", methods=["POST"])
@auth.role_required("Admin")
def api_reset_user_password(user_id):
    """Admin can set a new password for ANY user, including their own."""
    new_password = request.form.get("new_password", "")
    user = db.get_user_by_id(user_id)
    problem = auth.password_problem(new_password) if user else "That user no longer exists."
    if problem:
        flash(problem, "error")
        return redirect(url_for("users_page"))
    auth.set_password(user, new_password)
    if user_id == session["user_id"]:
        auth.start_session(db.get_user_by_id(user_id))   # everyone else holding it is signed out
    flash("Password updated.", "ok")
    return redirect(url_for("users_page"))


@app.route("/account", methods=["GET", "POST"])
@auth.login_required
def account_page():
    """Self-service password change for whoever is logged in, regardless
    of role - doesn't require Admin access like the /users page does."""
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        user = db.get_user_by_id(session["user_id"])
        problem = auth.password_problem(new_password)
        # Within the same limits as the login: somebody at an unlocked
        # browser should not get to guess the password here instead.
        _, refused = auth.attempt_login(user["username"], current_password, request.remote_addr or "")
        if PUBLIC_DEMO and user["username"] == "demo":
            # Every visitor signs in with it: one of them must not be able
            # to lock out the others.
            flash("The shared demo password can't be changed.", "error")
        elif refused:
            flash("Current password is incorrect." if refused == "wrong" else
                  "Too many failed attempts. Try again in a few minutes.", "error")
        elif problem:
            flash(problem, "error")
        elif new_password != confirm_password:
            flash("New password and confirmation don't match.", "error")
        else:
            auth.set_password(user, new_password)
            auth.start_session(db.get_user_by_id(user["id"]))   # signs out every other session
            flash("Password changed successfully.", "ok")
    return render_template("account.html")


# ---------------------------------------------------------------------
# Core stats / logs / alerts API
# ---------------------------------------------------------------------

@app.route("/api/stats")
@auth.login_required
def api_stats():
    return jsonify(db.get_stats())


def _filters_from_request():
    """Shared query-param parsing for both /api/logs and /api/alerts."""
    args = request.args
    return {
        "search": args.get("search") or None,
        "date_from": args.get("date_from") or None,
        "date_to": args.get("date_to") or None,
        "limit": min(int(args.get("limit", 25)), 500),   # cap so a bad request can't pull the whole DB
        "offset": int(args.get("offset", 0)),
    }


@app.route("/api/logs")
@auth.login_required
def api_logs():
    f = _filters_from_request()
    try:
        rows, total = db.search_logs(
            source=request.args.get("source") or None,
            event_type=request.args.get("event_type") or None,
            host=request.args.get("host") or None,
            user=request.args.get("user") or None,
            source_ip=request.args.get("source_ip") or None,
            search=f["search"], date_from=f["date_from"], date_to=f["date_to"],
            query=request.args.get("q") or None,
            limit=f["limit"], offset=f["offset"],
        )
    except query_lang.QueryError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"logs": rows, "total": total})


@app.route("/api/alerts")
@auth.login_required
def api_alerts():
    f = _filters_from_request()
    try:
        rows, total = db.search_alerts(
            severity=request.args.get("severity") or None,
            status=request.args.get("status") or None,
            mitre_id=request.args.get("mitre_id") or None,
            related_user=request.args.get("related_user") or None,
            related_ip=request.args.get("related_ip") or None,
            search=f["search"], date_from=f["date_from"], date_to=f["date_to"],
            query=request.args.get("q") or None,
            limit=f["limit"], offset=f["offset"],
        )
    except query_lang.QueryError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"alerts": rows, "total": total})


@app.route("/api/alerts/<int:alert_id>/status", methods=["POST"])
@auth.role_required("Analyst")
def api_update_alert_status(alert_id):
    """Triage workflow: mark an alert New / Acknowledged / Resolved.
    Requires Analyst or Admin - Viewers can look but not touch."""
    status = (request.get_json(silent=True) or {}).get("status")
    if status not in ("New", "Acknowledged", "Resolved"):
        return jsonify({"error": "status must be New, Acknowledged, or Resolved"}), 400
    db.update_alert_status(alert_id, status)
    return jsonify({"ok": True, "id": alert_id, "status": status})


@app.route("/api/alerts/export.csv")
@auth.login_required
def api_export_alerts_csv():
    """Exports alerts matching the current filters as a CSV download -
    same filter params as /api/alerts, but returns everything that
    matches (no pagination) since it's meant to leave the app."""
    rows, _ = db.search_alerts(
        severity=request.args.get("severity") or None,
        status=request.args.get("status") or None,
        mitre_id=request.args.get("mitre_id") or None,
        related_user=request.args.get("related_user") or None,
        related_ip=request.args.get("related_ip") or None,
        search=request.args.get("search") or None,
        date_from=request.args.get("date_from") or None,
        date_to=request.args.get("date_to") or None,
        limit=10000, offset=0,
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp", "severity", "status", "rule_name", "description",
                      "related_user", "related_ip", "mitre_id", "mitre_technique"])
    for a in rows:
        writer.writerow([a["timestamp"], a["severity"], a["status"], a["rule_name"],
                          a["description"], a["related_user"], a["related_ip"],
                          a["mitre_id"], a["mitre_technique"]])
    return Response(
        buf.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=alerts_export.csv"},
    )


@app.route("/api/logs/export.csv")
@auth.login_required
def api_export_logs_csv():
    rows, _ = db.search_logs(
        source=request.args.get("source") or None,
        event_type=request.args.get("event_type") or None,
        host=request.args.get("host") or None,
        user=request.args.get("user") or None,
        source_ip=request.args.get("source_ip") or None,
        search=request.args.get("search") or None,
        date_from=request.args.get("date_from") or None,
        date_to=request.args.get("date_to") or None,
        limit=10000, offset=0,
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp", "source", "event_id", "event_type", "user", "source_ip", "host", "message"])
    for l in rows:
        writer.writerow([l["timestamp"], l["source"], l["event_id"], l["event_type"],
                          l["user"], l["source_ip"], l["host"], l["message"]])
    return Response(
        buf.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=logs_export.csv"},
    )


@app.route("/api/report/<period>")
@auth.login_required
def api_report(period):
    """Generates a report on demand and sends it as a download.
    /api/report/daily or /api/report/weekly"""
    if period not in ("daily", "weekly"):
        abort(404)
    filepath = report.build_report(period)
    return send_file(filepath, as_attachment=True, download_name=os.path.basename(filepath))


@app.route("/api/ai-summary")
@auth.role_required("Analyst")
def api_ai_summary():
    """On-demand AI incident summary over a time window (default: last 24h).
    Gated at Analyst role or above since each call costs real API usage -
    Viewers can see summaries already generated but not spend the quota
    generating new ones. Requires ANTHROPIC_API_KEY to be set - see
    ai_summary.py for setup."""
    hours = int(request.args.get("hours", 24))
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
    alerts, _ = db.search_alerts(date_from=since, limit=200)
    result = ai_summary.summarize(alerts)
    return jsonify(result)


# ---------------------------------------------------------------------
# IOC watchlist API
# ---------------------------------------------------------------------

@app.route("/api/iocs")
@auth.login_required
def api_list_iocs():
    return jsonify(db.list_iocs())


@app.route("/api/iocs", methods=["POST"])
@auth.role_required("Analyst")
def api_add_ioc():
    data = request.get_json(silent=True) or {}
    indicator = (data.get("indicator") or "").strip()
    ioc_type = data.get("ioc_type") or "ip"
    description = data.get("description") or ""
    if not indicator:
        return jsonify({"error": "indicator is required"}), 400
    db.add_ioc(indicator, ioc_type, description, session.get("username"))
    return jsonify({"ok": True})


@app.route("/api/iocs/<int:ioc_id>/delete", methods=["POST"])
@auth.role_required("Analyst")
def api_delete_ioc(ioc_id):
    db.delete_ioc(ioc_id)
    return jsonify({"ok": True})


@app.route("/api/iocs/search")
@auth.login_required
def api_search_ioc():
    indicator = request.args.get("q", "").strip()
    if not indicator:
        return jsonify({"results": []})
    return jsonify({"results": db.search_iocs_in_logs(indicator)})


# ---------------------------------------------------------------------
# Asset inventory API
# ---------------------------------------------------------------------

@app.route("/api/assets")
@auth.login_required
def api_assets():
    return jsonify(db.get_assets_summary())


@app.route("/api/assets/<hostname>", methods=["POST"])
@auth.role_required("Analyst")
def api_update_asset(hostname):
    data = request.get_json(silent=True) or {}
    db.upsert_asset_meta(
        hostname,
        data.get("criticality", "Medium"),
        data.get("owner", ""),
        data.get("notes", ""),
    )
    return jsonify({"ok": True})


# ---------------------------------------------------------------------
# Risk scoring API
# ---------------------------------------------------------------------

@app.route("/api/risk")
@auth.login_required
def api_risk():
    days = int(request.args.get("days", 7))
    return jsonify(db.get_risk_scores(days=days))


# ---------------------------------------------------------------------
# Attack timeline API
# ---------------------------------------------------------------------

@app.route("/api/timeline")
@auth.login_required
def api_timeline():
    entity_type = request.args.get("type", "user")
    entity_value = request.args.get("value", "")
    if entity_type not in ("user", "host") or not entity_value:
        return jsonify({"error": "type must be 'user' or 'host', and value is required"}), 400
    return jsonify(db.get_timeline(entity_type, entity_value))


# ---------------------------------------------------------------------
# MITRE ATT&CK heatmap API
# ---------------------------------------------------------------------

@app.route("/api/mitre-matrix")
@auth.login_required
def api_mitre_matrix():
    return jsonify(db.get_mitre_matrix())


# ---------------------------------------------------------------------
# Background workers
# ---------------------------------------------------------------------

def start_background_collector(mode="demo"):
    """Runs the log collector in a background thread so the web server
    and the collection process run at the same time."""
    if mode == "demo":
        target = collector.run_demo_generator
    else:
        target = collector.collect_windows_events
    thread = threading.Thread(target=target, daemon=True)
    thread.start()


def start_report_scheduler():
    """Checks once a minute whether it's time to auto-generate a report.
    Daily report: once every day at 00:05. Weekly report: Mondays at 00:10.
    Simple and dependency-free - good enough for a single-instance app like this."""
    def loop():
        last_daily_date = None
        last_weekly_date = None
        while True:
            now = datetime.now()
            today = now.date()
            if now.hour == 0 and now.minute == 5 and last_daily_date != today:
                try:
                    path = report.build_report("daily")
                    print(f"[SCHEDULER] Auto-generated daily report: {path}")
                except Exception as e:
                    print(f"[SCHEDULER] Daily report failed: {e}")
                last_daily_date = today
            if now.weekday() == 0 and now.hour == 0 and now.minute == 10 and last_weekly_date != today:
                try:
                    path = report.build_report("weekly")
                    print(f"[SCHEDULER] Auto-generated weekly report: {path}")
                except Exception as e:
                    print(f"[SCHEDULER] Weekly report failed: {e}")
                last_weekly_date = today
            time_module.sleep(30)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()


if __name__ == "__main__":
    import sys

    db.init_db()
    rules.register_all_rules()
    saved_queries.register_builtin_queries()
    auth.ensure_default_admin()

    # Usage:
    #   python app.py            -> demo mode (simulated logs, works anywhere)
    #   python app.py windows    -> real Windows Event Viewer collection
    mode = "windows" if len(sys.argv) > 1 and sys.argv[1] == "windows" else "demo"
    start_background_collector(mode)
    start_report_scheduler()
    syslog_listener.start_syslog_listener_thread()

    print(f"Mini SIEM running in '{mode}' mode.")
    print("Dashboard: http://127.0.0.1:5000")
    print("On-demand reports: http://127.0.0.1:5000/api/report/daily  or  /weekly")
    # host="0.0.0.0" is required for VMs/other machines to reach this at
    # all - the default (127.0.0.1) only accepts connections from this
    # same machine, which silently blocks every forwarder and remote
    # dashboard access regardless of firewall rules.
    app.run(debug=False, host="0.0.0.0", port=5000)
