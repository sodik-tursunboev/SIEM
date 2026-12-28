"""
sigma_rules.py
--------------
Support for Sigma rules - the open, YAML-based, vendor-neutral detection
rule format used across the real SIEM industry (Splunk, Elastic, Sentinel,
Wazuh, Chronicle all support importing Sigma rules). Being able to say
"my SIEM supports Sigma" is a genuinely valuable line for a resume/interview
because it's a real, widely-recognized standard - not something invented
for this project.

This is a SIMPLIFIED Sigma interpreter, not a full implementation of the
spec (the full spec supports far more condition logic, aggregations, and
field modifiers than we need here). It supports the part of Sigma that
covers the vast majority of real-world detection rules:

    title: Some Detection Name
    id: <uuid>
    status: stable
    description: What this catches and why it matters
    logsource:
        category: authentication      # informational: NOT evaluated, so a rule
                                      # should also name the EventID it is for
    detection:
        selection:
            EventID: 4625
            field2: value2
        condition: selection
    level: high
    tags:
        - attack.credential_access
        - attack.t1110

Supported: any condition built from and / or / not, brackets, "1 of", "all of"
and "them"; the modifiers contains, startswith, endswith and all; the * and ?
wildcards with backslash escapes; null; keyword lists. Not supported, and
refused with a reason instead of being accepted and never firing: other
modifiers (re, cidr, base64...), aggregations and timeframe.

One deliberate simplification: CommandLine and Image without a wildcard match
as a substring, because the collectors deliver one text line per event.

Rules shipped with the app live in sigma_rules/. Rules added through the Sigma
Rules page go to a sigma_rules folder in the app's data directory, because the
shipped folder of the .exe is a temporary one that disappears on exit. Files
in either folder are picked up automatically, no code change needed.
"""

import os
import fnmatch
import glob
import re
from functools import lru_cache

import yaml

import database as db
import paths
RULES_DIR = paths.resource_path("sigma_rules")
CUSTOM_RULES_DIR = paths.data_path("sigma_rules")
MAX_RULE_BYTES = 64 * 1024

# Maps a Sigma field name -> the matching key on our own log dict, since
# Sigma rules are usually written against raw Windows field names.
FIELD_ALIASES = {
    "EventID": "event_id",
    "TargetUserName": "user",
    "User": "user",
    "IpAddress": "source_ip",
    "SourceIp": "source_ip",
    "Workstation": "host",
    "ComputerName": "host",
    "CommandLine": "message",
    "Image": "message",
    "Channel": "source",
}

# Other names the collectors use for the same field: native 4688 events call
# the program NewProcessName, and rendered event text uses spoken labels.
FIELD_SYNONYMS = {"Image": ("Image", "NewProcessName"), "ParentImage": ("ParentImage", "ParentProcessName")}
RENDERED_LABELS = {
    "Image": "New Process Name", "NewProcessName": "New Process Name", "CommandLine": "Process Command Line",
    "ParentImage": "Creator Process Name", "ParentProcessName": "Creator Process Name",
}
# The one-line texts collector.py builds from local Sysmon events.
LOCAL_SYSMON_RES = [re.compile(p, re.DOTALL) for p in (
    r"Sysmon ProcessCreate: (?P<Image>[^|]*) \| (?:ParentImage: (?P<ParentImage>[^|]*) \| )?CommandLine: (?P<CommandLine>.*)$",
    r"Sysmon ProcessAccess: (?P<SourceImage>.*?) accessed (?P<TargetImage>.*?) \| GrantedAccess: (?P<GrantedAccess>.*)$",
    r"Sysmon CreateRemoteThread: (?P<SourceImage>.*?) injected into (?P<TargetImage>.*?) \| StartAddress: (?P<StartAddress>.*)$",
    r"Sysmon DnsQuery: (?P<Image>.*?) queried (?P<QueryName>.*)$",
)]
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all"}
SEVERITY_BY_LEVEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
                     "informational": "Low"}

# Sigma technique tags look like "attack.t1110.003" - pull the ID back out
# in the format the rest of this app already uses ("T1110.003").
def _tag_list(rule) -> list:
    tags = rule.get("tags") or []
    return [str(t) for t in (tags if isinstance(tags, list) else [tags])]


def _mitre_id_from_tags(tags):
    for tag in tags or []:
        t = tag.lower()
        if t.startswith("attack.t"):
            return t.replace("attack.", "").upper()
    return None


def _load_rule_file(path):
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    _check_rule(data)
    data["_source_file"] = os.path.basename(path)
    return data


_file_cache = {}  # path -> (modification time, size, rule or None, error or None)


def _read_rule_files() -> list:
    """(file name, rule or None, error or None) for every rule file. A file is
    parsed again only when it changed, so an edited or new rule is still
    active on the very next event, without parsing all of them for each one."""
    found = {}
    for folder in (RULES_DIR, CUSTOM_RULES_DIR):
        for path in glob.glob(os.path.join(glob.escape(folder), "*.yml")) + \
                glob.glob(os.path.join(glob.escape(folder), "*.yaml")):
            found[os.path.basename(path)] = path
    out = []
    for name, path in sorted(found.items()):
        try:
            info = os.stat(path)
            cached = _file_cache.get(path)
            if not cached or cached[:2] != (info.st_mtime_ns, info.st_size):
                try:
                    cached = (info.st_mtime_ns, info.st_size, _load_rule_file(path), None)
                except (Exception, RecursionError) as e:
                    print(f"[SIGMA] Rule not active, failed to load {path}: {e}")
                    cached = (info.st_mtime_ns, info.st_size, None, str(e))
                _file_cache[path] = cached
        except OSError:
            continue  # removed since the folder was listed
        out.append((name, cached[2], cached[3]))
    return out


def load_rules():
    """Every usable rule. A broken file is left out, never the others."""
    return [rule for _, rule, _ in _read_rule_files() if rule]


# ---------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------

@lru_cache(maxsize=2048)
def _pattern(expected: str, free_start: bool, free_end: bool) -> tuple:
    """A Sigma string as the pieces between its * wildcards, each a (length,
    regex) pair. \\* and \\? are literal, \\\\ is one backslash, and any other
    backslash stands for itself."""
    pieces, i = [[]], 0
    while i < len(expected):
        c = expected[i]
        if c == "\\" and expected[i + 1:i + 2] in ("*", "?", "\\"):
            i += 1
            pieces[-1].append((1, re.escape(expected[i])))
        elif c == "*":
            pieces.append([])
        elif c == "?":
            pieces[-1].append((1, "."))
        else:
            pieces[-1].append((len(c.lower()), re.escape(c.lower())))
        i += 1
    if free_start:
        pieces.insert(0, [])
    if free_end:
        pieces.append([])
    return tuple((sum(n for n, _ in p), re.compile("".join(r for _, r in p), re.DOTALL)) for p in pieces)


def _text_matches(text: str, pieces: tuple) -> bool:
    """Whole-value wildcard match. Finds each piece in turn from the left
    instead of using one regex full of '.*', whose run time an attacker could
    blow up with a long command line."""
    text = text.lower()
    if len(pieces) == 1:
        return pieces[0][1].fullmatch(text) is not None
    first = pieces[0][1].match(text)
    if not first:
        return False
    position = first.end()
    for _, piece in pieces[1:-1]:
        found = piece.search(text, position)
        if not found:
            return False
        position = found.end()
    length, last = pieces[-1]
    return len(text) - length >= position and last.match(text, len(text) - length) is not None


def _message_values(field: str, message: str) -> list:
    """What the message says about one named field. All occurrences count: a
    command line can contain a fake ' | Image=...' but can't remove the real
    one. Only that field is read: a path mentioned in another field is not
    evidence about this one."""
    values = []
    # Only a command line has pipes of its own, so it runs up to the next name.
    value = r"(.*?)(?= \| [A-Za-z]+=|$)" if field == "CommandLine" else r"([^|\r\n]*)"
    for name in FIELD_SYNONYMS.get(field, (field,)):
        values += re.findall(rf"(?:^| \| ){re.escape(name)}={value}", message, re.DOTALL)
    for local in LOCAL_SYSMON_RES:
        # collector.py cuts all of these at 500 characters except the first,
        # which carries a whole command line. Longer ones are not its work, and
        # matching them takes time that grows with the square of the length.
        m = local.match(message) if local is LOCAL_SYSMON_RES[0] or len(message) <= 500 else None
        if m and m.groupdict().get(field) is not None:
            values.append(m.group(field))
    if field in RENDERED_LABELS:
        values += re.findall(rf"(?m)^[ \t]*{RENDERED_LABELS[field]}:[ \t]*(.*)$", message)
    return [v.strip() for v in values]


def _column_values(column: str, log: dict) -> list:
    """A log column, plus the other form a rule may reasonably expect."""
    value = "" if log[column] is None else str(log[column])
    values = [value]
    if column == "user" and "\\" in value:
        values.append(value.rsplit("\\", 1)[1])  # LAB\\bob
    elif column == "host" and "." in value:
        values.append(value.split(".")[0])
    elif log.get("source") == "Sysmon" and column == "event_id" and value == "4688":
        values.append("1")  # process creation is stored under its Security number
    elif column == "source" and value == "Sysmon":
        values.append("Microsoft-Windows-Sysmon/Operational")
    return values


def _field_matches(key: str, expected, log: dict) -> bool:
    field, *modifiers = key.split("|")
    if set(modifiers) - SUPPORTED_MODIFIERS:
        raise ValueError(f"modifier not supported in '{key}'")
    message = str(log.get("message") or "")
    column = FIELD_ALIASES.get(field, field.lower())
    in_message = column == "message"
    values = _column_values(column, log) if not in_message and column in log else _message_values(field, message)

    def matches(item) -> bool:
        if item is None or item == "":
            return not any(values)
        text = str(item).lower() if isinstance(item, bool) else str(item)
        free_start = "contains" in modifiers or "endswith" in modifiers
        free_end = "contains" in modifiers or "startswith" in modifiers
        if in_message and not modifiers and "*" not in text:
            free_start = free_end = True
        pieces = _pattern(text, free_start, free_end)
        if any(_text_matches(v, pieces) for v in values):
            return True
        # The field could not be told apart from the rest of the text, or this
        # is a command line search that a planted " | X=" must not cut short.
        anywhere = pieces[0][0] == 0 and pieces[-1][0] == 0 and field == "CommandLine"
        if in_message and (not values or anywhere):
            return _text_matches(message, _pattern(text, True, True))
        return False

    items = expected if isinstance(expected, list) else [expected]
    return bool(items) and (all if "all" in modifiers else any)(matches(i) for i in items)


def _selection_matches(selection, log: dict) -> bool:
    """A map needs EVERY field to match; a list needs ANY entry, each entry
    being a map or a keyword to look for in the message. Empty never matches."""
    if isinstance(selection, dict):
        return bool(selection) and all(_field_matches(k, v, log) for k, v in selection.items())
    if isinstance(selection, list):
        return any(_selection_matches(entry, log) for entry in selection)
    return _text_matches(str(log.get("message") or ""), _pattern(str(selection), True, True))


# ---------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------

def _selections(detection: dict) -> dict:
    return {k: v for k, v in detection.items() if k != "condition"}


def _parse_condition(detection: dict):
    """Turns detection.condition into nested ("and"/"or"/"not"/"of"/"name", ...)
    tuples. Raises ValueError for anything it does not understand, because
    guessing would mean a rule that fires always or never."""
    names = [str(n) for n in _selections(detection)]
    condition = detection.get("condition") or "all of them"
    if isinstance(condition, list):  # older rules: any of several conditions
        condition = " or ".join(f"({c})" for c in condition)
    tokens = re.findall(r"[()]|[^\s()]+", str(condition))

    def peek():
        return tokens[0].lower() if tokens else ""

    def expression():
        parts = [conjunction()]
        while peek() == "or":
            tokens.pop(0)
            parts.append(conjunction())
        return ("or", parts) if len(parts) > 1 else parts[0]

    def conjunction():
        parts = [term()]
        while peek() == "and":
            tokens.pop(0)
            parts.append(term())
        return ("and", parts) if len(parts) > 1 else parts[0]

    def term():
        if not tokens:
            raise ValueError("condition ends too early")
        token = tokens.pop(0)
        if token.lower() == "not":
            return ("not", [term()])
        if token == "(":
            inner = expression()
            if peek() != ")":
                raise ValueError("condition has an unclosed bracket")
            tokens.pop(0)
            return inner
        if token not in names and peek() == "of" and (token.lower() in ("all", "any") or token.isdigit()):
            tokens.pop(0)
            wanted = tokens.pop(0) if tokens else ""
            chosen = [n for n in names if not n.startswith("_")] if wanted.lower() == "them" \
                else [n for n in names if fnmatch.fnmatchcase(n, wanted)]
            if not chosen:
                raise ValueError(f"condition refers to '{wanted}', which matches no selection")
            count = {"all": len(chosen), "any": 1}.get(token.lower()) or int(token)
            return ("of", [("name", n) for n in chosen], count)
        if token not in names:
            raise ValueError(f"condition contains '{token}', which is not a selection name or a supported "
                             f"operator (aggregations such as count() are not supported)")
        return ("name", token)

    tree = expression()
    if tokens:
        raise ValueError(f"condition is not understood from '{tokens[0]}' on")
    return tree


def _rule_matches(rule: dict, log: dict) -> bool:
    detection = rule.get("detection", {})
    selections = {str(k): v for k, v in _selections(detection).items()}

    def holds(node) -> bool:
        kind, body = node[0], node[1]
        if kind == "name":
            return _selection_matches(selections[body], log)
        if kind == "not":
            return not holds(body[0])
        if kind == "of":
            return sum(holds(n) for n in body) >= node[2]
        return (all if kind == "and" else any)(holds(n) for n in body)

    return holds(_parse_condition(detection))


def _check_rule(data):
    """Raises ValueError, in words a rule author can act on, for a rule this
    interpreter can't run. Such a rule used to be accepted and listed as
    active although it never fired, or fired on every event."""
    if not isinstance(data, dict):
        raise ValueError("Rule must be a YAML mapping (see the example rules for the expected shape).")
    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("Rule is missing required field: detection (a mapping with selections and a condition)")
    if "timeframe" in detection:
        raise ValueError("timeframe is not supported")

    def check_selection(name, selection):
        if isinstance(selection, dict) and selection:
            for key, expected in selection.items():
                unknown = set(str(key).split("|")[1:]) - SUPPORTED_MODIFIERS
                if unknown or not isinstance(key, str):
                    raise ValueError(f"'{key}' uses an unsupported modifier. "
                                     f"Supported: {', '.join(sorted(SUPPORTED_MODIFIERS))}")
                values = expected if isinstance(expected, list) else [expected]
                if not values or any(isinstance(v, (dict, list)) for v in values):
                    raise ValueError(f"'{key}' in '{name}' needs a value or a flat list of values")
        elif isinstance(selection, list) and selection:
            for entry in selection:
                if isinstance(entry, dict):
                    check_selection(name, entry)
                elif isinstance(entry, list) or entry in (None, ""):
                    raise ValueError(f"'{name}' may only list keywords or field mappings")
        else:
            raise ValueError(f"selection '{name}' must be a non-empty mapping or list")

    for name, selection in _selections(detection).items():
        check_selection(name, selection)
    _parse_condition(detection)


def evaluate_all(new_log: dict) -> list:
    """One alert per matching rule, most severe first. All of them count: with
    only the first match, a noisy low-severity rule early in the alphabet hid
    a critical one on the same event."""
    alerts = []
    for rule in load_rules():
        try:
            if _rule_matches(rule, new_log):
                title = str(rule.get("title") or rule["_source_file"])
                mitre_id = _mitre_id_from_tags(_tag_list(rule))
                alerts.append({
                    "rule_name": f"[Sigma] {title}",
                    "severity": SEVERITY_BY_LEVEL.get(str(rule.get("level") or "medium").lower(), "Medium"),
                    "description": str(rule.get("description") or "").strip() or "Matched a Sigma detection rule.",
                    "related_user": new_log.get("user"),
                    "related_ip": new_log.get("source_ip"),
                    "mitre_id": mitre_id,
                    "mitre_technique": title if mitre_id else None,
                })
        except Exception as e:
            print(f"[SIGMA] Error evaluating rule {rule.get('_source_file')}: {e}")
    order = ["Critical", "High", "Medium", "Low"]
    return sorted(alerts, key=lambda a: order.index(a["severity"]))


def evaluate_sigma(new_log: dict):
    """The most severe match as a single alert dict, or None."""
    return next(iter(evaluate_all(new_log)), None)


def list_loaded_rules():
    """Summary info for the Sigma Rules management page. A file that can't be
    used is listed too, with the reason, so it is not mistaken for coverage."""
    out = []
    for name, rule, error in _read_rule_files():
        rule = rule or {}
        out.append({
            "file": name,
            "title": str(rule.get("title") or ("(unusable rule file)" if error else "(untitled)")),
            "level": str(rule.get("level") or "medium").lower(),
            "description": str(rule.get("description") or ""),
            "tags": _tag_list(rule),
            "condition": f"NOT ACTIVE: {error}" if error else str(rule["detection"].get("condition") or "all of them"),
        })
    return out


class _NoAliasLoader(yaml.SafeLoader):
    """A few nested YAML aliases expand to gigabytes as soon as the rule is
    listed. No Sigma rule needs them."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise ValueError("YAML aliases (*name) are not supported in rules")
        return super().compose_node(parent, index)


def _log_change(text: str):
    """Leaves a trace of who changed what is being detected."""
    db.insert_log({
        "timestamp": datetime.utcnow().isoformat(), "source": "SIEM", "event_id": 0,
        "event_type": "SIEM_DetectionChanged", "user": session.get("username", "unknown"),
        "source_ip": request.remote_addr or "", "host": "mini-siem", "message": text,
    })


def save_new_rule(yaml_text: str) -> str:
    """Validates and saves a Sigma rule submitted through the UI. Returns
    the filename it was saved as. Raises ValueError with a helpful message
    if the YAML is invalid or missing required fields."""
    if not isinstance(yaml_text, str) or not yaml_text.strip():
        raise ValueError("Paste a rule in YAML format.")
    if len(yaml_text.encode("utf-8", "replace")) > MAX_RULE_BYTES:
        raise ValueError("Rule is too large.")
    try:
        data = yaml.load(yaml_text, Loader=_NoAliasLoader)
        if isinstance(data, dict):
            if not str(data.get("title") or "").strip():
                raise ValueError("Rule is missing required field: title")
            if not isinstance(data.get("detection"), dict) or not data["detection"].get("condition"):
                raise ValueError("Rule is missing required field: detection.condition")
        _check_rule(data)
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML: {e}")
    except RecursionError:
        raise ValueError("Rule is nested too deeply.")

    title = str(data["title"])
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in title).lower()[:60]
    filename = f"custom_{safe_name}.yml"
    # Saving the same title again is an edit. A different title that shortens
    # to the same file name would silently replace somebody else's rule.
    for name, rule, _ in _read_rule_files():
        if name == filename and rule and str(rule.get("title")) != title:
            raise ValueError(f"The rule '{rule.get('title')}' already uses the file name {filename}. "
                             f"Choose a different title.")
    os.makedirs(CUSTOM_RULES_DIR, exist_ok=True)
    with open(os.path.join(CUSTOM_RULES_DIR, filename), "w", encoding="utf-8") as f:
        f.write(yaml_text)
    return filename


def delete_rule(filename: str):
    """Only deletes rules added by a user (custom_*.yml), and only inside the
    two rule folders - guards against a filename like '../../something' being
    used to delete an unrelated file on disk."""
    safe_filename = os.path.basename(filename)
    if not safe_filename.endswith((".yml", ".yaml")):
        raise ValueError("Not a Sigma rule file.")
    if not safe_filename.startswith("custom_"):
        raise ValueError("Rules shipped with the app can't be deleted.")
    for folder in (CUSTOM_RULES_DIR, RULES_DIR):
        path = os.path.join(folder, safe_filename)
        if os.path.exists(path):
            os.remove(path)


# ---------------------------------------------------------------------
# Self-contained Flask Blueprint - same pattern as ai_summary.py, so
# wiring this in needs zero changes to app.py's own route logic. Only
# two lines needed there: import sigma_rules, then
# app.register_blueprint(sigma_rules.bp)
# ---------------------------------------------------------------------
from datetime import datetime
from flask import Blueprint, request, jsonify, render_template, session
import auth

bp = Blueprint("sigma_rules", __name__)


@bp.route("/sigma")
@auth.login_required
def sigma_page():
    return render_template("sigma.html")


@bp.route("/api/sigma")
@auth.login_required
def api_list_sigma():
    return jsonify(list_loaded_rules())


@bp.route("/api/sigma", methods=["POST"])
@auth.role_required("Analyst")
def api_add_sigma():
    data = request.get_json(silent=True)
    yaml_text = data.get("yaml", "") if isinstance(data, dict) else ""
    try:
        filename = save_new_rule(yaml_text)
        _log_change(f"Sigma rule saved: {filename}")
        return jsonify({"ok": True, "filename": filename})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sigma/<path:filename>/delete", methods=["POST"])
@auth.role_required("Analyst")
def api_delete_sigma(filename):
    try:
        delete_rule(filename)
        _log_change(f"Sigma rule deleted: {os.path.basename(filename)}")
        return jsonify({"ok": True})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
