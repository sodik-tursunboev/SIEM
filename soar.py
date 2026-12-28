"""
soar.py
-------
SOAR = Security Orchestration, Automation and Response. Where every other
module in this app DETECTS things, this one can ACT on them - block an
attacker's IP in the firewall, disable a compromised account. This is
what separates a SIEM (watches and alerts) from a SOAR (watches, alerts,
and can respond) - a real distinction worth knowing for interviews.

SAFETY DESIGN - read this before changing defaults:
  - Nothing executes automatically out of the box. Every playbook match
    creates a PENDING action that a human has to click Approve on. This
    is deliberate: auto-running firewall/account changes on a machine
    you're actively using for work is a great way to lock yourself out
    of your own PC. AUTO_FIRE_RULES below is empty by default - add a
    rule_name to it only once you're confident in that specific rule's
    accuracy and you understand what executing it does.
  - Even on approval, a few hard guardrails can't be bypassed (see
    _is_safe_to_disable / _is_safe_to_block below) - the point is that a
    typo or a bad detection shouldn't be able to disable your own admin
    account or block your own management IP.
  - All actions - pending, approved, executed, rejected, failed - are
    logged permanently in the actions table for audit purposes. Nothing
    happens silently.

Two actions are implemented, since they're the two that are both genuinely
useful and safe to automate on a single machine:
  - block_ip     : adds a Windows Firewall inbound block rule
  - disable_user : disables a local OS account (net user /active:no)

Both act on the machine the SIEM itself runs on, never on a remote host. An
account named in another machine's log is therefore not disabled: a different
person's local account here may have the same name.

Run on Windows for real block_ip/disable_user execution. On non-Windows
(this includes wherever you're just reading the code), execution is
simulated and clearly labeled as such - the workflow, approval, and audit
trail all still work for demoing the feature.
"""

import getpass
import ipaddress
import os
import re
import platform
import socket
import subprocess
from datetime import datetime, timedelta

import database as db
import auth

IS_WINDOWS = platform.system() == "Windows"

# ---------------------------------------------------------------------
# Playbooks: which alert patterns suggest which response action.
# Matched against alert["rule_name"] by substring (case-insensitive).
# ---------------------------------------------------------------------
PLAYBOOKS = [
    {"match": "brute force", "action": "block_ip", "reason": "Repeated failed logons from this IP"},
    {"match": "password spray", "action": "block_ip", "reason": "Password spray source IP"},
    {"match": "ssh brute force", "action": "block_ip", "reason": "Repeated failed SSH logons from this IP"},
    {"match": "suspicious sudo command", "action": "disable_user", "reason": "Account ran a known-risky sudo command"},
    {"match": "privilege escalation", "action": "disable_user", "reason": "Account performed unauthorized privilege escalation"},
    {"match": "credential dumping", "action": "disable_user", "reason": "Account associated with credential dumping tool execution"},
]

# Rules allowed to fire WITHOUT approval. Empty by default - see the
# safety note above. Add a rule_name (exact match) here only once you
# trust it, e.g.: AUTO_FIRE_RULES = {"Brute Force - Repeated Failed Logons (Source IP)"}
AUTO_FIRE_RULES = set()

# Accounts that can NEVER be disabled through this feature, no matter
# what triggered the playbook - a bad detection should not be able to
# lock out the machine's own admin or system accounts.
PROTECTED_ACCOUNTS = {"administrator", "admin", "system", "root", "svc_backup"}

# IP ranges that can NEVER be blocked - protects your own local network
# (gateway included) and loopback from a detection accidentally cutting off
# your own access. In order: this-host, private, carrier NAT / VPN, loopback,
# link-local, private, private, multicast, reserved and broadcast.
PROTECTED_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
)]


def _now():
    return datetime.utcnow().isoformat()


def _local_names() -> set:
    """Every name this machine goes by, lowercased. "mini-siem" is the host
    the app writes on events about its own login page."""
    names = {platform.node(), socket.gethostname(), os.environ.get("COMPUTERNAME", ""), "mini-siem"}
    return {n.lower() for name in names if name for n in (name, name.split(".")[0])}


def _own_accounts() -> set:
    try:
        return {getpass.getuser().lower()}
    except Exception:
        return set()


def _own_addresses() -> set:
    """Addresses of this machine, including the one it uses to go out."""
    found = set()
    try:
        found.update(i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # picks a route; UDP connect sends nothing
            found.add(s.getsockname()[0])
    except OSError:
        pass
    return found


def _clean_target(action_type: str, target: str) -> str:
    """The one spelling that is checked, stored, shown and executed, so a
    guardrail can never pass one form of a value while another one is run."""
    target = str(target or "").strip()
    if action_type == "block_ip":
        return target[7:] if target.lower().startswith("::ffff:") else target
    machine, separator, name = target.partition("\\")
    if separator and machine.lower() in _local_names() | {"."}:
        return name.strip()
    return target


def _is_safe_to_disable(username: str, host: str = "") -> tuple:
    if not username or not username.strip():
        return False, "No username provided."
    name = username.rsplit("\\", 1)[-1].strip().lower()
    if name in PROTECTED_ACCOUNTS | _own_accounts():
        return False, f"'{username}' is a protected account and cannot be disabled through SOAR."
    if name in ("unknown", "-"):
        return False, "The event does not say which account it was."
    # Characters Windows forbids in local account names. They also keep a name
    # from a log line from reading as an option ("/domain") or a domain account.
    if re.search(r'["/\\\[\]:;|=,+*?<>@\x00-\x1f]', username):
        return False, f"'{username}' is not a local account name on this machine."
    if IS_WINDOWS and host and host.lower().split(".")[0] not in _local_names():
        return False, (f"'{username}' was seen on '{host}', not on this machine. "
                       f"Disable the account there.")
    return True, ""


def _is_safe_to_block(ip: str, host: str = "") -> tuple:
    if not ip or not ip.strip():
        return False, "No IP address provided."
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False, f"'{ip}' doesn't look like a valid IPv4 address."
    if any(address in network for network in PROTECTED_NETWORKS):
        return False, f"'{ip}' is in a protected range and cannot be blocked through SOAR."
    return True, ""


def _event_host(alert_id) -> str:
    """The machine the alert's log came from, or "" if unknown."""
    conn = db.get_connection()
    row = conn.execute("SELECT logs.host FROM alerts JOIN logs ON logs.id = alerts.log_id "
                       "WHERE alerts.id = ?", (alert_id,)).fetchone()
    conn.close()
    return (row["host"] or "") if row else ""


def _already_queued(action_type: str, target: str, status: str, reason: str):
    """Id of the same action still waiting, or refused for the same reason in
    the last hour. One brute force raises an alert per attempt; without this
    each queued its own copy, pushing other actions off the page."""
    since = (datetime.utcnow() - timedelta(hours=1)).isoformat()
    conn = db.get_connection()
    row = conn.execute(
        "SELECT id FROM soar_actions WHERE action_type = ? AND target = ? AND status = ? "
        "AND (status = 'Pending' OR (reason = ? AND timestamp >= ?)) ORDER BY id DESC LIMIT 1",
        (action_type, target, status, reason, since)).fetchone()
    conn.close()
    return row["id"] if row else None


def _claim(action_id: int, status: str, who: str, message: str) -> bool:
    """Moves a Pending action on, for exactly one caller."""
    conn = db.get_connection()
    cur = conn.execute(
        "UPDATE soar_actions SET status = ?, executed_by = ?, executed_at = ?, result_message = ? "
        "WHERE id = ? AND status = 'Pending'", (status, who, _now(), message, action_id))
    conn.commit()
    conn.close()
    return cur.rowcount == 1


# ---------------------------------------------------------------------
# Playbook matching - called after every alert is created
# ---------------------------------------------------------------------

def check_playbooks(alert: dict):
    """Looks at a freshly-created alert, and if it matches a playbook,
    queues a response action (Pending, unless the rule is in
    AUTO_FIRE_RULES). Safe to call on every alert - most won't match
    anything and this is a no-op."""
    rule_name_lower = (alert.get("rule_name") or "").lower()

    for playbook in PLAYBOOKS:
        if playbook["match"] not in rule_name_lower:
            continue

        action_type = playbook["action"]
        target = _clean_target(
            action_type, alert.get("related_ip") if action_type == "block_ip" else alert.get("related_user"))
        if not target:
            continue  # nothing to act on

        host = _event_host(alert.get("id"))
        checker = _is_safe_to_block if action_type == "block_ip" else _is_safe_to_disable
        is_safe, reason = checker(target, host)

        status = "Pending"
        result_message = playbook["reason"]
        if host and host.lower().split(".")[0] not in _local_names():
            result_message += f" (event from '{host}'; the action runs on the SIEM machine, not there)"
        if not is_safe:
            status = "Blocked"
            result_message = f"Guardrail prevented this action: {reason}"

        existing = _already_queued(action_type, target, status, result_message)
        if existing:
            return existing

        action_id = db.insert_soar_action({
            "timestamp": _now(),
            "alert_id": alert.get("id"),
            "rule_name": alert.get("rule_name"),
            "action_type": action_type,
            "target": target,
            "status": status,
            "reason": result_message,
            "executed_by": None,
            "executed_at": None,
            "result_message": None,
        })

        if is_safe and alert.get("rule_name") in AUTO_FIRE_RULES:
            execute_action(action_id, executed_by="AUTO_FIRE")

        return action_id  # one action per alert is enough for this scale
    return None


# ---------------------------------------------------------------------
# Execution - the part that actually touches the OS
# ---------------------------------------------------------------------

def _run_command(cmd: list) -> tuple:
    """Runs a real OS command. Returns (success, output). Never raises -
    failures are captured and returned as a result string instead, since
    a failed response action should show up in the audit trail, not
    crash the request handling it."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15)
        if result.returncode == 0:
            return True, (result.stdout or "Command completed successfully.").strip()[:500]
        return False, (result.stderr or result.stdout or "Command failed.").strip()[:500]
    except Exception as e:
        return False, f"Failed to run command: {e}"


def _system_tool(name: str) -> str:
    """Full path, so a netsh.exe or net.exe lying next to the app or in the
    current folder is not run in its place - with administrator rights."""
    return os.environ.get("SystemRoot", r"C:\Windows").rstrip("\\") + "\\System32\\" + name


def _block_ip(ip: str) -> tuple:
    if not IS_WINDOWS:
        return True, f"[SIMULATED - not running on Windows] Would run: netsh advfirewall firewall add rule name=\"SIEM Block {ip}\" dir=in action=block remoteip={ip}"
    rule_name = f"SIEM_Block_{ip.replace('.', '_')}"
    cmd = [_system_tool("netsh.exe"), "advfirewall", "firewall", "add", "rule",
           f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}"]
    return _run_command(cmd)


def _disable_user(username: str) -> tuple:
    if not IS_WINDOWS:
        return True, f"[SIMULATED - not running on Windows] Would run: net user {username} /active:no"
    cmd = [_system_tool("net.exe"), "user", username, "/active:no"]
    return _run_command(cmd)


def execute_action(action_id: int, executed_by: str, requester_ip: str = None):
    """Actually performs the action. Called when an analyst clicks Approve,
    or by check_playbooks() itself for AUTO_FIRE_RULES."""
    action = db.get_soar_action(action_id)
    if not action:
        return {"ok": False, "error": "Action not found."}
    if action["status"] not in ("Pending",):
        return {"ok": False, "error": f"Action already {action['status']}, cannot execute again."}

    # Check again: the action may have been queued before a guardrail existed.
    target, host = _clean_target(action["action_type"], action["target"]), _event_host(action["alert_id"])
    is_safe, reason = True, ""
    if action["action_type"] == "block_ip":
        is_safe, reason = _is_safe_to_block(target, host)
        if is_safe and target in _own_addresses() | {_clean_target("block_ip", requester_ip)}:
            is_safe, reason = False, f"'{target}' is this machine's address or the one you are connected from."
    elif action["action_type"] == "disable_user":
        is_safe, reason = _is_safe_to_disable(target, host)
    if not is_safe:
        message = f"Guardrail prevented this action: {reason}"
        _claim(action_id, "Blocked", executed_by, message)
        return {"ok": False, "error": message}

    # Taken before running, so a double click or a second analyst can't run it
    # twice. If the app dies in between, "Executing" is what is really known.
    if not _claim(action_id, "Executing", executed_by, ""):
        return {"ok": False, "error": "Action was already handled, cannot execute again."}

    if action["action_type"] == "block_ip":
        success, output = _block_ip(target)
    elif action["action_type"] == "disable_user":
        success, output = _disable_user(target)
    else:
        success, output = False, f"Unknown action type: {action['action_type']}"

    db.update_soar_action(action_id, {
        "status": "Executed" if success else "Failed",
        "executed_by": executed_by,
        "executed_at": _now(),
        "result_message": output,
    })
    return {"ok": success, "output": output}


def reject_action(action_id: int, rejected_by: str):
    action = db.get_soar_action(action_id)
    if not action:
        return {"ok": False, "error": "Action not found."}
    if action["status"] != "Pending":
        return {"ok": False, "error": f"Action already {action['status']}, cannot reject."}
    if not _claim(action_id, "Rejected", rejected_by, "Rejected by analyst."):
        return {"ok": False, "error": "Action was already handled, cannot reject."}
    return {"ok": True}


# ---------------------------------------------------------------------
# Self-contained Flask Blueprint - same pattern as ai_summary.py and
# sigma_rules.py. app.py only needs: import soar; app.register_blueprint(soar.bp)
# ---------------------------------------------------------------------
from flask import Blueprint, jsonify, render_template, request, session

bp = Blueprint("soar", __name__)


@bp.route("/soar")
@auth.login_required
def soar_page():
    return render_template("soar.html")


@bp.route("/api/soar/actions")
@auth.login_required
def api_list_actions():
    return jsonify(db.list_soar_actions(limit=100))


@bp.route("/api/soar/actions/<int:action_id>/approve", methods=["POST"])
@auth.role_required("Analyst")
def api_approve_action(action_id):
    result = execute_action(action_id, executed_by=session.get("username", "unknown"),
                            requester_ip=request.remote_addr)
    return jsonify(result)


@bp.route("/api/soar/actions/<int:action_id>/reject", methods=["POST"])
@auth.role_required("Analyst")
def api_reject_action(action_id):
    result = reject_action(action_id, rejected_by=session.get("username", "unknown"))
    return jsonify(result)


@bp.route("/api/soar/playbooks")
@auth.login_required
def api_list_playbooks():
    return jsonify({
        "playbooks": PLAYBOOKS,
        "auto_fire_rules": list(AUTO_FIRE_RULES),
        "platform": "Windows" if IS_WINDOWS else "Non-Windows (simulated execution)",
    })
