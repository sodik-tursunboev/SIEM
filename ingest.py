"""
ingest.py
---------
Receiving side of log forwarding. Remote machines (your Windows Server
2022 VM, Windows Enterprise VM, etc.) run forwarder.py, which POSTs each
event here. This validates a shared secret, then feeds the event through
the exact same save_event() pipeline local collection uses - so forwarded
events get the same detection rules, MITRE tagging, SOAR playbooks,
everything, with zero special-casing anywhere else in the app.

AUTH MODEL: this endpoint is machine-to-machine, not a logged-in browser
session, so it doesn't use the same cookie-based auth as everything else.
Instead, forwarders send a shared secret in the X-SIEM-Key header. Set it
with the SIEM_INGEST_KEY environment variable before starting the app -
if you don't set one, a random key is generated and printed once at
startup (same pattern as the default admin password).

One key is shared by every forwarder, so whoever has it can send events in
the name of any host. The address each event really came from is stored as
sender_ip (hunt for it with sender:192.0.2.1).

This is HTTP, not HTTPS - fine for an isolated lab/VM network, but if you
ever point this at anything beyond your own local network, that traffic
(including the shared secret) is unencrypted. Worth knowing, and worth
mentioning if this comes up in an interview.
"""

import hmac
import os
import secrets
import sqlite3

import collector
import rules

import paths
KEY_FILE = paths.data_path("ingest_key.txt")


def _load_or_create_key():
    if os.environ.get("SIEM_INGEST_KEY"):
        return os.environ["SIEM_INGEST_KEY"]
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE) as f:
            key = f.read().strip()
        if key:  # empty after a crash or a full disk: an empty key would let anyone in
            return key
    key = secrets.token_hex(16)
    # Readable by this user only (on Windows the per-user folder does that).
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    print(f"[INGEST] Generated a new forwarder key (also saved to {KEY_FILE}):")
    print(f"[INGEST]   {key}")
    print(f"[INGEST] Use this as SIEM_INGEST_KEY on every machine running forwarder.py")
    return key


INGEST_KEY = _load_or_create_key()

# Fields a forwarded event must include - anything else is optional and
# defaults sensibly, same as local collection does.
REQUIRED_FIELDS = {"event_id", "event_type", "host"}

# The text fields, with their default and the longest value stored. The sender
# is another machine, so none of this can be left to forwarder.py.
TEXT_FIELDS = {
    "source": ("Forwarded", 100), "event_type": ("", 100), "user": ("", 256),
    "source_ip": ("", 100), "host": ("", 256), "message": ("", collector.MAX_KEPT_MESSAGE),
}
MAX_BODY_BYTES = 128 * 1024


def key_ok(supplied) -> bool:
    """Checks an X-SIEM-Key header. Constant-time, and never true without a key."""
    return bool(INGEST_KEY) and hmac.compare_digest((supplied or "").encode(), INGEST_KEY.encode())


# ---------------------------------------------------------------------
# Self-contained Flask Blueprint - app.py only needs:
#   import ingest
#   app.register_blueprint(ingest.bp)
# ---------------------------------------------------------------------
from flask import Blueprint, request, jsonify

bp = Blueprint("ingest", __name__)


@bp.route("/api/ingest/event", methods=["POST"])
def api_ingest_event():
    if not key_ok(request.headers.get("X-SIEM-Key")):
        return jsonify({"error": "Invalid or missing X-SIEM-Key header."}), 401

    request.max_content_length = MAX_BODY_BYTES
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Expected a JSON object."}), 400

    missing = [name for name in REQUIRED_FIELDS if data.get(name) in (None, "")]
    if missing:
        return jsonify({"error": f"Missing required fields: {sorted(missing)}"}), 400

    text = {}
    for name, (default, longest) in TEXT_FIELDS.items():
        value = default if data.get(name) is None else data[name]
        if not isinstance(value, str):
            return jsonify({"error": f"Bad event data: {name} must be text."}), 400
        text[name] = value[:longest]

    try:
        event_id = int(data["event_id"])
        if not 0 <= event_id < 2 ** 32:
            raise ValueError("event_id is out of range")
    except (ValueError, TypeError, OverflowError) as e:
        return jsonify({"error": f"Bad event data: {e}"}), 400

    # These mark events the SIEM records about its own login page. A remote
    # machine has none to report, and could blame an attack on any address.
    if event_id == rules.EVENT_SIEM_LOGIN_FAILED or text["source"].strip().upper() == "SIEM":
        return jsonify({"error": "Bad event data: reserved for the SIEM's own events."}), 400

    try:
        entry, alerts = collector.save_event(
            event_id=event_id, sender_ip=request.remote_addr, **text,
        )
    except sqlite3.OperationalError as e:
        # Not stored (locked or full). 503 tells the forwarder to keep it.
        return jsonify({"error": f"Could not store the event: {e}"}), 503

    return jsonify({"ok": True, "log_id": entry["id"], "alerts_triggered": len(alerts)})


@bp.route("/api/ingest/ping")
def api_ingest_ping():
    """Lets a forwarder (or you, with curl/browser) verify connectivity
    and the key BEFORE setting up continuous forwarding - saves a lot of
    'is it even reaching the server' debugging."""
    if not key_ok(request.headers.get("X-SIEM-Key")):
        return jsonify({"error": "Invalid or missing X-SIEM-Key header."}), 401
    return jsonify({"ok": True, "message": "Ingest endpoint reachable and key accepted."})
