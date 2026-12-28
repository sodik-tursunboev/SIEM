"""
linux_rules.py
--------------
Linux-specific log parsing + detection rules, layered on top of the
generic syslog receiver (syslog_listener.py). Covers the most common
Linux auth events: SSH logons, sudo usage, su, and user account changes -
the Linux equivalent of the Windows Event ID rules in rules.py.

WHY THIS EXISTS: syslog_listener.py's generic parser can receive any
syslog line and stores it fine, but its field extraction is generic
(a loose "user=X" regex, first IP found anywhere in the text). Real
Linux auth logs don't format things that way - sshd writes "Failed
password for root from 203.0.113.5 port 51226 ssh2", not "user=root".
Without daemon-specific parsing, every SSH/sudo/su log would come through
with an empty user field and none of the detection rules below could
ever match. refine_linux_fields() re-parses the raw message using the
actual format each daemon uses.

These rules key off event_type values the syslog listener assigns based
on the syslog "tag" field (e.g. "Syslog:sshd", "Syslog:sudo").
"""

import re
import database as db

# ---------------------------------------------------------------------
# Refined field extraction for common Linux daemons - real auth.log formats
# ---------------------------------------------------------------------

# The user name is whatever the client sent, spaces and " from 198.51.100.7
# port 22" included. sshd writes the real address last, so the name is matched
# greedily and the pattern is tied to the end of the line; matching the first
# "from" let an attacker choose the address that gets blamed (and blocked).
_SSHD_PEER = r"(?P<ip>[0-9A-Fa-f:.]+(?:%\w+)?)"
_SSHD_END = r"(?: ssh2?)?(?:: .*)?\]?\s*$"
SSHD_FAILED_RE = re.compile(
    rf"Failed \S+ for (?:invalid user )?(?P<user>.*) from {_SSHD_PEER} port (?P<port>\d+){_SSHD_END}"
)
SSHD_ACCEPTED_RE = re.compile(
    rf"Accepted \S+ for (?P<user>.*) from {_SSHD_PEER} port (?P<port>\d+){_SSHD_END}"
)
SSHD_INVALID_USER_RE = re.compile(rf"Invalid user (?P<user>.*) from {_SSHD_PEER}(?: port \d+)?\]?\s*$")
# OpenSSH 9.8 and later log from the per-connection process "sshd-session".
SSHD_TAGS = ("sshd", "sshd-session")
# rsyslog folds identical lines into "message repeated 4 times: [ ... ]".
SSHD_FAILURE_STARTS = ("Failed ", "Invalid user ", "message repeated ")
SSHD_FAILURE_RE = re.compile(
    r"(?:message repeated (?P<times>\d+) times: \[ ?)?"
    r"(?:(?P<failed>Failed (?:password|keyboard-interactive\S*) for )|Invalid user )"
)
SUDO_RE = re.compile(r"^(?P<user>\S+)\s*:.*COMMAND=(?P<command>.+)$")
SU_RE = re.compile(r"\(to (?P<target>\S+)\)\s*(?P<user>\S+) on")
SU_SESSION_OPENED_RE = re.compile(r"session opened for user \S+ by (?P<user>[\w.\-]+)\(")
USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)")
# usermod/useradd, gpasswd (which Debian's adduser calls), and SUSE wording.
# The matching "shadow group" line is the same change logged a second time.
GROUP_GRANT_RES = [
    re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"),
    re.compile(r"user (?P<user>\S+) added by \S+ to group (?P<group>\S+)"),
    re.compile(r"members of group (?P<group>\S+) set by \S+ to (?P<user>\S+)"),
    re.compile(r"account added to group - account=(?P<user>[^,]+), group=(?P<group>[^,]+)"),
]
PRIVILEGED_GROUPS = {"sudo", "wheel", "admin"}


def refine_linux_fields(tag: str, message: str, fallback_user: str, fallback_ip: str):
    """Re-extracts user/ip from the raw message using daemon-specific
    patterns, since the generic syslog regex misses most of these.
    Falls back to whatever the generic parser already found if no
    daemon-specific pattern matches. Call this from syslog_listener.py
    right after the generic parse."""
    user, ip = fallback_user, fallback_ip

    if tag in SSHD_TAGS:
        m = SSHD_FAILED_RE.search(message) or SSHD_ACCEPTED_RE.search(message) or SSHD_INVALID_USER_RE.search(message)
        if m:
            user = m.group("user").strip()
            ip = m.group("ip")
    elif tag == "sudo":
        m = SUDO_RE.search(message)
        if m:
            user = m.group("user").strip()
    elif tag == "su":
        m = SU_RE.search(message) or SU_SESSION_OPENED_RE.search(message)
        if m:
            user = m.group("user")

    return user, ip


# ---------------------------------------------------------------------
# Detection rules - same shape as rules.py, so they plug straight into
# the existing evaluate() pipeline once added to the RULES list there.
# ---------------------------------------------------------------------

def _ssh_failure(log: dict):
    """(kind, number of attempts) for a failed sshd logon line, else None."""
    if log["event_type"] not in [f"Syslog:{tag}" for tag in SSHD_TAGS]:
        return None
    m = SSHD_FAILURE_RE.match(log.get("message") or "")
    if not m:
        return None
    return ("failed" if m.group("failed") else "invalid", int((m.group("times") or "1")[:6]))


def rule_ssh_brute_force(new_log: dict):
    """5+ SSH failed password attempts, same user or IP, within 5 minutes.
    Linux equivalent of the Windows brute-force rule."""
    if not _ssh_failure(new_log):
        return None

    if not new_log["user"] and not new_log["source_ip"]:
        return None
    # Only lines that start like a failure: a limit is safe for those alone,
    # "Connection closed" lines would push them out.
    recent = [(l, _ssh_failure(l)) for l in db.get_logs_since(
        5, event_types=[f"Syslog:{tag}" for tag in SSHD_TAGS], user=new_log["user"],
        source_ip=new_log["source_ip"], message_starts=SSHD_FAILURE_STARTS, limit=2000)]

    def attempts(field):
        # An unknown user gives an "Invalid user" line AND a "Failed password"
        # line for one attempt, so count the two kinds apart, not together.
        totals = {}
        for l, failure in recent:
            if failure and new_log[field] and l[field] == new_log[field]:
                kind, times = failure
                totals[kind] = totals.get(kind, 0) + times
        return max(totals.values(), default=0)

    user_attempts, ip_attempts = attempts("user"), attempts("source_ip")

    base = {
        "related_user": new_log["user"], "related_ip": new_log["source_ip"],
        "mitre_id": "T1110", "mitre_technique": "Brute Force",
    }
    if user_attempts >= 5:
        return {**base, "rule_name": "SSH Brute Force - Repeated Failed Logons (User)", "severity": "High",
                "description": f"{user_attempts} failed SSH logon attempts for user "
                                f"'{new_log['user']}' within 5 minutes."}
    if ip_attempts >= 5:
        return {**base, "rule_name": "SSH Brute Force - Repeated Failed Logons (Source IP)", "severity": "High",
                "description": f"{ip_attempts} failed SSH logon attempts from IP "
                                f"'{new_log['source_ip']}' within 5 minutes."}
    return None


SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh"}


def _opens_root_shell(msg: str) -> bool:
    """sudo to a shell or su, with or without options ("su -", "bash -i"), but
    not to run one command or script, and not as another user."""
    if "user=" in msg and "user=root" not in msg:
        return False
    # The working directory is logged before the command and may itself contain
    # "COMMAND=", so look at every part rather than only the first.
    for part in msg.split("command=")[1:]:
        if re.search(r"(?:/bin/su|/bin/bash|/bin/sh)\s*$", part):
            return True
        words = part.split()
        program = words[0].rsplit("/", 1)[-1] if words else ""
        if "-c" in words:
            continue
        operands = [w for w in words[1:] if not w.startswith("-")]
        if (program in SHELLS and not operands) or (program == "su" and operands in ([], ["root"])):
            return True
    return False


def rule_linux_privilege_escalation(new_log: dict):
    """su to root, or sudo used to get an interactive root shell -
    direct escalation to root, distinct from just running one command."""
    msg = (new_log.get("message") or "").lower()

    if new_log["event_type"] == "Syslog:su" and ("(to root)" in msg or "session opened for user root" in msg):
        return {
            "rule_name": "Linux Privilege Escalation - su to root",
            "severity": "Medium",
            "description": (f"User '{new_log['user']}' tried to switch to the root account via su and failed."
                            if "failed su" in msg else
                            f"User '{new_log['user']}' switched to the root account via su."),
            "related_user": new_log["user"], "related_ip": new_log["source_ip"],
            "mitre_id": "T1548", "mitre_technique": "Abuse Elevation Control Mechanism",
        }
    if new_log["event_type"] == "Syslog:sudo" and _opens_root_shell(msg):
        return {
            "rule_name": "Linux Privilege Escalation - sudo to shell",
            "severity": "Medium",
            "description": f"User '{new_log['user']}' used sudo to get an interactive root shell.",
            "related_user": new_log["user"], "related_ip": new_log["source_ip"],
            "mitre_id": "T1548", "mitre_technique": "Abuse Elevation Control Mechanism",
        }
    return None


# Common attacker-favorite commands run via sudo, each mapped to the
# real technique it's usually part of.
SUSPICIOUS_SUDO_PATTERNS = {
    "curl": ("T1105", "Ingress Tool Transfer"),
    "wget": ("T1105", "Ingress Tool Transfer"),
    "chmod 777": ("T1222", "File and Directory Permissions Modification"),
    "nc -e": ("T1059", "Command and Scripting Interpreter"),
    "/etc/shadow": ("T1003", "OS Credential Dumping"),
    "usermod -ag sudo": ("T1098", "Account Manipulation"),
    "usermod -ag wheel": ("T1098", "Account Manipulation"),
    "iptables -f": ("T1562", "Impair Defenses"),
    "systemctl stop": ("T1562", "Impair Defenses"),
    "history -c": ("T1070.003", "Indicator Removal: Clear Command History"),
}


def _sudo_pattern(keyword: str):
    """The words in order, as whole words, with other arguments allowed in
    between: "nc -e" is "nc 203.0.113.9 4444 -e /bin/sh", not "rsync -e"."""
    start = "" if keyword.startswith("/") else r"(?<![\w.-])"
    return re.compile(start + r"(?:\s.*?)?\s+".join(re.escape(w) for w in keyword.split()) + r"(?!\w)")


_SUDO_PATTERNS = {keyword: _sudo_pattern(keyword) for keyword in SUSPICIOUS_SUDO_PATTERNS}


def rule_suspicious_sudo_command(new_log: dict):
    if new_log["event_type"] != "Syslog:sudo":
        return None
    # Only the command: the working directory may be called /opt/curl.
    command = (new_log.get("message") or "").lower().partition("command=")[2]
    for keyword, (mitre_id, mitre_name) in SUSPICIOUS_SUDO_PATTERNS.items():
        if _SUDO_PATTERNS[keyword].search(command):
            return {
                "rule_name": "Suspicious Sudo Command",
                "severity": "High",
                "description": f"User '{new_log['user']}' ran a sudo command matching a "
                                f"known risky pattern: '{keyword}'.",
                "related_user": new_log["user"], "related_ip": new_log["source_ip"],
                "mitre_id": mitre_id, "mitre_technique": mitre_name,
            }
    return None


def rule_linux_user_created(new_log: dict):
    if new_log["event_type"] not in ("Syslog:useradd", "Syslog:adduser"):
        return None
    message = new_log.get("message") or ""
    # useradd also logs the private group, each group membership, and failures.
    if message.startswith(("new group", "add '", "failed")):
        return None
    m = USERADD_RE.search(message)
    created_user = m.group("user") if m else new_log["user"]
    return {
        "rule_name": "New Linux User Created",
        "severity": "Medium",
        "description": f"A new local Linux user account was created: '{created_user}'.",
        "related_user": created_user, "related_ip": new_log["source_ip"],
        "mitre_id": "T1136.001", "mitre_technique": "Create Account: Local Account",
    }


def rule_linux_user_added_to_privileged_group(new_log: dict):
    if new_log["event_type"] not in ("Syslog:usermod", "Syslog:useradd", "Syslog:adduser",
                                     "Syslog:gpasswd", "Syslog:groupadd"):
        return None
    message = new_log.get("message") or ""
    m = next((m for m in (r.search(message) for r in GROUP_GRANT_RES) if m), None)
    if not m or m.group("group").strip().lower() not in PRIVILEGED_GROUPS:
        return None
    user = m.group("user")
    return {
        "rule_name": "Linux User Added to Privileged Group",
        "severity": "Critical",
        "description": f"User '{user}' was added to a privileged group (sudo/wheel/admin).",
        "related_user": user, "related_ip": new_log["source_ip"],
        "mitre_id": "T1098", "mitre_technique": "Account Manipulation",
    }


# Same pattern as anomaly.RULES - a plain list of rule functions that
# rules.py's RULES list gets extended with.
RULES = [
    rule_ssh_brute_force,
    rule_linux_privilege_escalation,
    rule_suspicious_sudo_command,
    rule_linux_user_created,
    rule_linux_user_added_to_privileged_group,
]
