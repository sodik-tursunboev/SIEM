"""
forwarder.py
------------
Runs ON a remote Windows machine (your Server 2022 VM, Windows Enterprise
VM, etc.) - NOT on your main SIEM machine. Reads that machine's own
Windows Event Log (Security, System, and Sysmon's Operational channel)
and forwards each event over HTTP to your main SIEM's ingest endpoint,
where it goes through the exact same detection pipeline as locally-
collected events.

This is a single, standalone file on purpose - copy just this one file to
each VM. It doesn't need the rest of the SIEM project there.

SETUP ON EACH REMOTE WINDOWS MACHINE:
  1. Install Python 3.10+ if not already there.
  2. pip install requests   (pywin32 not required - this uses PowerShell)
  3. Set two environment variables (get the key from your main SIEM's
     startup log, or ingest_key.txt in its project folder):

       set SIEM_URL=http://<your-main-windows-IP>:5000
       set SIEM_INGEST_KEY=<the key from ingest_key.txt>

  4. Run as Administrator (needed to read the Security log):
       python forwarder.py

  5. Watch the console - it prints every event it sends and the SIEM's
     response, so you can immediately see if forwarding is working.

CRITICAL DESIGN NOTE - SYSMON EVENT ID REMAPPING:
Sysmon uses its own event numbering scheme (1-25ish) that's completely
separate from Windows' native Security/System event IDs. But every
process-related detection rule on the SIEM side (rule_suspicious_process,
rule_suspicious_powershell - the exact rules that catch Atomic Red Team
process-execution tests) is written to check for event_id == 4688, the
native Windows "a process was created" ID. If Sysmon's ProcessCreate
(raw ID 1) gets forwarded as-is, those rules silently never match it -
not because the detection logic is wrong, but because the event never
even reaches it under an ID it recognizes. This was a real, confirmed
bug in an earlier version of this file: logs arrived and stored
correctly, message text had the exact attack pattern in it, and
alerts_triggered still came back 0 every time, purely because of this
ID mismatch.

The fix: Sysmon Event ID 1 (ProcessCreate) gets deliberately remapped to
event_id 4688 / event_type "ProcessCreated" before sending - matching the
exact same convention used by this project's local collector.py for
Sysmon collection, so forwarded and locally-collected Sysmon data behave
identically once they reach the SIEM.

WHY EVERYTHING GOES THROUGH POWERSHELL / Get-WinEvent:
Get-WinEvent's raw XML, parsed field-by-field, reliably hands back exact
named field values (CommandLine, TargetUserName, etc.) for every event
source - including modern manifest-based events like Security-Auditing
4688 with command-line auditing enabled, and Sysmon's structured
EventData. This avoids needing pywin32 at all.

WHEN THE SIEM IS DOWN, OR THIS PROGRAM IS NOT RUNNING: events stay in the
Windows log and are sent later. How far it got is kept in forwarder_state.json
next to this file; delete that file to start from now instead. The very first
start begins at that moment. What Windows overwrites before it is read is lost,
and the console says how much.

To test connectivity BEFORE setting up continuous forwarding, this script
pings the SIEM's /api/ingest/ping endpoint first and tells you clearly if
it can't reach it or the key is wrong.
"""

import base64
import html
import ipaddress
import os
import re
import sys
import json
import socket
import time
import platform
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import urlsplit

import requests

SIEM_URL = os.environ.get("SIEM_URL", "").rstrip("/")
INGEST_KEY = os.environ.get("SIEM_INGEST_KEY", "")
POLL_SECONDS = int(os.environ.get("SIEM_POLL_SECONDS", "10"))

# Each entry: (friendly log name, actual channel name as Get-WinEvent expects it)
LOG_SOURCES = [
    ("Security", "Security"),
    ("System", "System"),
    ("Sysmon", "Microsoft-Windows-Sysmon/Operational"),
]

# Event IDs we actually care about, and a friendly name for each. Sysmon has
# its own map: the System log uses low IDs too, and an event 8 from there is
# not a remote thread.
#
# NOTE: Sysmon ID 1 (ProcessCreate) is intentionally NOT given a
# "SysmonProcessCreate" label here - see SYSMON_REMAP below. It's handled
# as a special case so it reaches the SIEM as event_id 4688, matching
# what rule_suspicious_process / rule_suspicious_powershell check for.
EVENT_TYPE_MAP = {
    5140: "NetworkShareAccessed", 5145: "NetworkShareAccessChecked",
    # Security / System (classic Windows auditing)
    4624: "SuccessfulLogon", 4625: "FailedLogon", 4740: "AccountLockout",
    4720: "UserCreated", 4732: "AddedToAdminGroup", 4688: "ProcessCreated",
    1102: "LogCleared", 6416: "USBDeviceInserted", 4698: "ScheduledTaskCreated",
    7045: "ServiceInstalled", 4768: "KerberosAuthTicketRequested", 4769: "KerberosServiceTicketRequested",
}
SYSMON_EVENT_TYPE_MAP = {
    # Sysmon Operational (ID 1 handled separately - see SYSMON_REMAP)
    2: "SysmonFileCreateTime", 3: "SysmonNetworkConnect",
    5: "SysmonProcessTerminate", 6: "SysmonDriverLoad", 7: "SysmonImageLoad",
    8: "SysmonCreateRemoteThread", 9: "SysmonRawAccessRead", 10: "SysmonProcessAccess",
    11: "SysmonFileCreate", 12: "SysmonRegistryCreateDelete", 13: "SysmonRegistryValueSet",
    14: "SysmonRegistryRename", 15: "SysmonFileCreateStreamHash", 17: "SysmonPipeCreated",
    18: "SysmonPipeConnected", 22: "SysmonDnsQuery", 23: "SysmonFileDelete",
    24: "SysmonClipboardChange", 25: "SysmonProcessTampering",
}

# Sysmon event IDs that get remapped to a Windows-native equivalent ID
# before being sent, so existing detection rules (written against native
# Windows event IDs) fire against Sysmon-sourced data without needing
# their own Sysmon-specific copy of every rule. Currently just
# ProcessCreate -> 4688 (ProcessCreated), since that's what
# rule_suspicious_process/rule_suspicious_powershell key off of, and it's
# the one that matters most for Atomic Red Team-style process execution
# tests. (Sysmon 10/ProcessAccess is deliberately NOT remapped here - see
# EVENT_TYPE_MAP above - since "a process accessed another process" is a
# conceptually different event from "a process was created", and the
# LSASS Access hunt query already finds it fine via message content.)
SYSMON_REMAP = {
    1: (4688, "ProcessCreated"),   # Sysmon ProcessCreate -> Windows-native ProcessCreated
}

# Candidate XML field names to try, in priority order, for each output
# field we send to the SIEM. Named EventData fields differ by event type,
# so we just take the first one that's actually present on this event.
USER_FIELD_CANDIDATES = [
    "TargetUserName", "SubjectUserName", "AccountName", "MemberName", "User", "UserName",
]
IP_FIELD_CANDIDATES = ["IpAddress", "SourceIp", "DestinationIp", "SourceAddress"]

# Fields worth surfacing in the human-readable "message" string when
# present - this is what detection rules' substring matching (mimikatz,
# -enc, etc.) actually searches, so the more of these we include, the
# more real detection content is available to match against.
MESSAGE_FIELD_CANDIDATES = [
    "ShareName",  # Preserve the detection field before the 500-character cap.
    "NewProcessName", "ProcessName", "Image", "ParentImage", "ParentProcessName", "CommandLine",
    "TargetFilename", "ObjectName", "ServiceFileName", "ImagePath", "ServiceName",
    "TaskName", "DestinationIp", "DestinationPort", "QueryName",
    "TargetUserName", "SubjectUserName", "RelativeTargetName",
    "GrantedAccess", "TargetImage", "SourceImage", "StartAddress",
    "TicketEncryptionType", "TicketOptions", "MemberName", "PrivilegeList",
]

# Longest message sent. A process or service keeps its whole command line (8191
# characters is the most cmd.exe takes): cut at 500, padding hid the rest of a
# command from every rule.
MAX_MESSAGE = 500
MAX_COMMAND_MESSAGE = 8192
COMMAND_EVENT_IDS = {4688, 7045}

USERS_SID = "S-1-5-32-545"
_created_accounts = {}   # SID -> name, from the 4720 events seen so far

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _extract_fields(xml_text):
    """Pull every <Data Name=...>value</Data> field out of an event's XML
    into a plain dict, e.g. {'CommandLine': '...', 'TargetUserName': '...'}."""
    fields = {}
    try:
        root = ET.fromstring(xml_text)
        event_data = root.find(f"{_NS}EventData")
        if event_data is not None:
            for data in event_data.findall(f"{_NS}Data"):
                name = data.get("Name")
                if name:
                    fields[name] = (data.text or "").strip()
        # 1102 (log cleared) has its fields under UserData instead.
        for data in root.findall(f"{_NS}UserData//*"):
            if len(data) == 0:
                fields[data.tag.rsplit("}", 1)[-1]] = (data.text or "").strip()
    except (ET.ParseError, ValueError):
        # Windows writes control characters into the XML although XML does not
        # allow them, and the parser refuses the whole event for one of them.
        # An attacker can put one in a command line, so read the fields anyway.
        for name, value in re.findall(r"<Data Name=['\"]([^'\"]+)['\"]>([^<]*)</Data>", xml_text):
            fields[name] = html.unescape(value).strip()
    return fields


def say(text):
    """print() for text that contains event data. Whoever caused the event
    chose part of it, so control characters (terminal escape sequences) are
    shown escaped, and a character the console can't display is replaced: a
    plain print() raises on it, which would end the forwarder."""
    text = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(text.encode(encoding, "replace").decode(encoding))


def _clean_ip(value):
    """Kerberos events write IPv4 as ::ffff:192.0.2.1, which would not match
    the same address in any other event."""
    return value[7:] if value.lower().startswith("::ffff:") else value


def _event_user(event_id, fields):
    """The account an event is about."""
    if event_id == 4720 and fields.get("TargetSid"):
        _created_accounts[fields["TargetSid"]] = fields.get("TargetUserName", "")
    if event_id != 4732:
        return _first_present(fields, USER_FIELD_CANDIDATES)

    # Added to a group. TargetUserName is the group here, and Windows writes
    # "-" as the name of a member of a local group and gives only the SID, so
    # the name comes from the event that created the account. Not for the
    # Users group: Windows adds every new account to it, and the rule reads
    # "created, then added" as an attacker making an admin.
    name, sid = _first_present(fields, ["MemberName"]), fields.get("MemberSid", "")
    if name.upper().startswith("CN="):  # "CN=John Doe,CN=Users,DC=corp"
        name = name.split(",")[0][3:]
    elif not name and fields.get("TargetSid") != USERS_SID:
        name = _created_accounts.get(sid, "")
    fields["MemberName"] = name or sid  # the rule reads it from the message
    return fields["MemberName"]


def _first_present(fields, candidates):
    for name in candidates:
        val = fields.get(name)
        if val and val != "-":
            return val
    return ""


def _build_message(fields):
    bits = []
    for name in MESSAGE_FIELD_CANDIDATES:
        val = fields.get(name)
        if val and val != "-":
            bits.append(f"{name}={val}")
    return " | ".join(bits) if bits else "(no structured fields on this event)"


def send_event(payload):
    """Returns False if the SIEM did not take the event but may take it later.
    The caller then stops, and reads the event from the Windows log again on
    the next poll. True means done with it: stored, or refused for good."""
    try:
        r = requests.post(
            f"{SIEM_URL}/api/ingest/event",
            headers={"X-SIEM-Key": INGEST_KEY, "Content-Type": "application/json"},
            json=payload, timeout=10, allow_redirects=False,
        )
        if r.status_code == 200:
            data = r.json()
            say(f"[SENT] {payload['event_type']} (id={payload['event_id']}) user={payload['user']} "
                f"-> log_id={data['log_id']}, alerts={data['alerts_triggered']}")
            return True
        say(f"[REJECTED by SIEM] {r.status_code}: {r.text[:200]}")
        # 400, 413 and 500 are about this one event and would come back every
        # time. Everything else is about the server or the key.
        return r.status_code in (400, 413, 500)
    except (requests.RequestException, ValueError, KeyError, TypeError) as e:
        say(f"[NETWORK ERROR] Couldn't reach {SIEM_URL}, will send again: {e}")
        return False


def check_connectivity():
    print(f"Checking connectivity to {SIEM_URL} ...")
    try:
        r = requests.get(f"{SIEM_URL}/api/ingest/ping", headers={"X-SIEM-Key": INGEST_KEY}, timeout=10)
        if r.status_code == 200:
            print("Connected. Key accepted. Starting forwarding.\n")
            return True
        elif r.status_code == 401:
            print("Reached the SIEM, but the key was rejected. Check SIEM_INGEST_KEY matches "
                  "ingest_key.txt on the SIEM machine exactly.")
        else:
            print(f"Unexpected response: {r.status_code} {r.text[:200]}")
    except requests.RequestException as e:
        print(f"Could not reach {SIEM_URL} at all: {e}")
        print("Check: was the SIEM started with SIEM_HOST=0.0.0.0? Is Windows Firewall on the "
              "SIEM machine allowing port 5000? Can this VM even ping the SIEM machine's IP?")
    return False


# --- Polling via PowerShell / Get-WinEvent, used for ALL log sources -------

BATCH_SIZE = 1000   # events per poll, oldest first, so a backlog can't outgrow the timeout

# The first query goes by time, every later one by record number. Time alone
# loses events: they are not written in exact time order, and after the clock
# is set back (one command for an administrator) nothing is newer than StartTime.
# Record numbers start again when the log is deleted, so a newest record below
# the last one read means a new log, to be read from its start.
# The result is base64, because PowerShell writes the console code page and
# Python reads another one: a single "u" with an umlaut in a user name made the
# decoder fail on every poll from then on.
_PS_TEMPLATE = (
    "$ErrorActionPreference='SilentlyContinue'; $last={last}; "
    "$top=(Get-WinEvent -LogName '{channel}' -MaxEvents 1).RecordId; "
    "if ($top -and $top -lt $last) {{ $last=0 }}; "
    "$json = Get-WinEvent {query} -Oldest -MaxEvents {limit} | "
    "ForEach-Object {{ [PSCustomObject]@{{ RecordId=$_.RecordId; Id=$_.Id; "
    "TimeCreated=$_.TimeCreated.ToString('o'); Xml=$_.ToXml() }} }} | ConvertTo-Json -Compress -Depth 3; "
    "if ($json) {{ [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)) }} "
    "else {{ $Error | Where-Object {{ $_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' }} | "
    "Select-Object -First 1 | ForEach-Object {{ [Console]::Error.WriteLine($_.Exception.Message) }} }}"
)
_BY_TIME = "-FilterHashtable @{{LogName='{channel}'; StartTime='{start}'}}"
_BY_RECORD = "-LogName '{channel}' -FilterXPath ('*[System[EventRecordID>' + $last + ']]')"


def _powershell_path():
    """The full path. For a bare "powershell" Windows looks in the current
    folder before System32, and this runs as Administrator."""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return path if os.path.exists(path) else "powershell"


def _poll_command(channel, start, last):
    query = (_BY_RECORD if last else _BY_TIME).format(channel=channel, start=start)
    return _PS_TEMPLATE.format(channel=channel, last=last, query=query, limit=BATCH_SIZE)


def _powershell_args(command):
    return [_powershell_path(), "-NoProfile", "-NonInteractive", "-Command", command]


def _run_powershell_json(command):
    try:
        result = subprocess.run(_powershell_args(command), capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise RuntimeError("PowerShell did not answer within 30 seconds")
    out = result.stdout.strip()
    if not out:
        # Nothing new - or no right to read the log, or no such log. Say which.
        error = result.stderr.decode("ascii", "replace").strip()
        if error:
            raise RuntimeError(error[:300])
        return []
    data = json.loads(base64.b64decode(out))
    if isinstance(data, dict):
        return [data]
    return data


STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "forwarder_state.json")


def _init_state():
    # Start from "now" (in LOCAL time, not UTC - see note in _poll_channel)
    # so we only forward events from this point onward.
    return datetime.now().astimezone().isoformat(), 0


def _load_state():
    """Where the last run stopped in each log. Without it, stopping this
    program was a way to do anything unseen: only new events were read after a
    restart. Both values end up in a PowerShell command, so nothing but a plain
    time and number is taken from the file."""
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            kept = json.load(f)
        kept = kept if isinstance(kept, dict) else {}
    except FileNotFoundError:
        kept = {}
    except (OSError, ValueError) as e:
        say(f"[STATE] Could not read {STATE_FILE}, starting from now: {e}")
        kept = {}
    state = {}
    for friendly, _ in LOG_SOURCES:
        try:
            start, record = kept[friendly]
            good = (type(record) is int and 0 <= record < 10 ** 20
                    and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,16}(Z|[+-][0-9]{2}:[0-9]{2})?", start))
        except (KeyError, TypeError, ValueError):
            good = False
        state[friendly] = (start, record) if good else _init_state()
        if good:
            say(f"[{friendly}] Continuing where the last run stopped ({start}).")
    return state


def _save_state(state):
    try:
        with open(STATE_FILE + ".new", "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(STATE_FILE + ".new", STATE_FILE)  # whole or not at all, also in a crash
    except OSError as e:
        say(f"[STATE] Could not save the position, a restart would start from now: {e}")


def _is_self_generated_noise(fields: dict, out_event_type: str) -> bool:
    """The forwarder itself generates real, loggable Windows activity just
    by running: its own PowerShell polling subprocess (a new process every
    poll cycle), its own HTTP calls to the SIEM (a real network connection
    Sysmon dutifully logs), and PowerShell's own internal script-policy
    validation temp files. None of that is attacker activity - it's the
    forwarder watching itself and then forwarding what it saw, which
    floods real telemetry with self-referential noise instead of
    filtering it before it ever reaches the SIEM."""
    # Only the exact command, run by the real PowerShell: looking for
    # "Get-WinEvent" anywhere in it let an attacker hide any command by adding
    # those words as a comment, and a program can be started with any text as
    # its command line.
    command_line = (fields.get("CommandLine") or "")
    image = fields.get("NewProcessName") or fields.get("Image") or ""
    if "Get-WinEvent" in command_line and _is_own_poll(image, command_line):
        return True  # this IS the forwarder's own polling command being logged

    target_filename = (fields.get("TargetFilename") or "").rsplit("\\", 1)[-1]
    if re.fullmatch(r"__PSScriptPolicyTest_[a-z0-9]{8}\.[a-z0-9]{3}\.psm?1", target_filename, re.IGNORECASE):
        return True  # PowerShell's own internal script validation, not attacker-created

    if out_event_type == "SysmonNetworkConnect":
        image = (fields.get("Image") or "").lower()
        if "python.exe" in image and _is_siem(fields.get("DestinationIp"), fields.get("DestinationPort")):
            return True  # the forwarder's own outbound call TO the SIEM, not a C2 channel

    return False


def _is_own_poll(image, command_line):
    # A 32-bit Python gets the SysWOW64 copy when it asks for System32.
    if image.lower().replace("\\syswow64\\", "\\system32\\") != _powershell_path().lower():
        return False
    own = subprocess.list2cmdline(_powershell_args("COMMAND"))[:-len("COMMAND")]
    if not command_line.lower().startswith(own.lower()):
        return False
    command = command_line[len(own):].strip('"')
    values = re.match(r"\$ErrorActionPreference='SilentlyContinue'; \$last=(\d{1,20}); ", command)
    start = re.search(r"StartTime='([0-9T:.+-]+)'", command)
    return bool(values) and any(
        command == _poll_command(channel, start.group(1) if start else "", int(values.group(1)))
        for _, channel in LOG_SOURCES)


def _is_siem(address, port):
    siem = urlsplit(SIEM_URL)
    if port != str(siem.port or (443 if siem.scheme == "https" else 80)):
        return False
    try:
        known = {info[4][0] for info in socket.getaddrinfo(siem.hostname, None)}
        return ipaddress.ip_address(_clean_ip(address or "")) in {ipaddress.ip_address(ip) for ip in known}
    except (OSError, ValueError):
        return False


_last_poll_error = {}


def _poll_channel(friendly_name, channel, last_start_iso, last_max_record_id):
    try:
        events = _run_powershell_json(_poll_command(channel, last_start_iso, last_max_record_id))
        _last_poll_error.pop(friendly_name, None)
    except Exception as e:
        if _last_poll_error.get(friendly_name) != str(e):  # once, not every poll
            _last_poll_error[friendly_name] = str(e)
            say(f"[{friendly_name} POLL ERROR] Nothing is forwarded from this log until this is fixed: {e}")
        return last_start_iso, last_max_record_id

    if not events:
        return last_start_iso, last_max_record_id

    newest_time = last_start_iso
    newest_record = last_max_record_id

    if last_max_record_id:
        first, last = events[0].get("RecordId") or 0, events[-1].get("RecordId") or 0
        if last < last_max_record_id:
            print(f"[{friendly_name}] The log was deleted and started again - reading the new one from its start.")
            last_max_record_id = newest_record = 0
        elif first > last_max_record_id + 1:
            print(f"[{friendly_name}] LOST {first - last_max_record_id - 1} events: they were cleared or "
                  f"overwritten before they could be forwarded.")

    for ev in events:
        record_id = ev.get("RecordId") or 0
        if record_id and record_id <= last_max_record_id:
            continue

        event_id = ev.get("Id")
        time_created = ev.get("TimeCreated") or newest_time
        event_types = SYSMON_EVENT_TYPE_MAP if friendly_name == "Sysmon" else EVENT_TYPE_MAP

        # Sysmon events needing remapping to a Windows-native ID (see
        # SYSMON_REMAP docstring above) get checked first, since they
        # wouldn't otherwise be found in the map under their raw Sysmon ID
        # at all.
        if friendly_name == "Sysmon" and event_id in SYSMON_REMAP:
            out_event_id, out_event_type = SYSMON_REMAP[event_id]
        elif event_id in event_types:
            out_event_id, out_event_type = event_id, event_types[event_id]
        else:
            if record_id:
                newest_record = max(newest_record, record_id)
            newest_time = time_created
            continue

        try:
            fields = _extract_fields(ev.get("Xml") or "")
            noise = _is_self_generated_noise(fields, out_event_type)
            cap = MAX_COMMAND_MESSAGE if out_event_id in COMMAND_EVENT_IDS else MAX_MESSAGE
            payload = {
                "source": friendly_name,
                "event_id": out_event_id,
                "event_type": out_event_type,
                "user": _event_user(out_event_id, fields)[:256],  # a huge one would be refused by the SIEM
                "source_ip": _clean_ip(_first_present(fields, IP_FIELD_CANDIDATES)),
                "host": platform.node(),
                "message": (_delay_note(time_created) + _build_message(fields))[:cap],
            }
        except Exception as e:
            say(f"[EVENT ERROR] Skipped {friendly_name} event {record_id}, could not read it: {e!r}")
            noise = True

        if not noise and not send_event(payload):
            break  # stays in the Windows log, read again on the next poll

        if record_id:
            newest_record = max(newest_record, record_id)
        newest_time = time_created

    return newest_time, newest_record


def _delay_note(time_created):
    """The SIEM stamps events with the time they arrive. After an outage that
    is not when they happened, so say so in the message."""
    try:
        # Python before 3.11 reads neither 7 decimals nor a Z.
        created = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", time_created).replace("Z", "+00:00"))
        late = abs((datetime.now().astimezone() - created).total_seconds()) > 300
    except (TypeError, ValueError):
        return ""
    return f"EventTime={time_created} | " if late else ""


def main():
    if not SIEM_URL or not INGEST_KEY:
        print("Set SIEM_URL and SIEM_INGEST_KEY environment variables first. See the docstring "
              "at the top of this file for exact commands.")
        sys.exit(1)

    if not check_connectivity():
        sys.exit(1)

    state = _load_state()
    _save_state(state)

    print(f"Forwarding from {platform.node()} to {SIEM_URL} "
          f"({', '.join(f for f, _ in LOG_SOURCES)}) - polling every {POLL_SECONDS}s. Ctrl+C to stop.")
    while True:
        backlog = False
        before = dict(state)
        for friendly, channel in LOG_SOURCES:
            last_time, last_record = state[friendly]
            try:
                state[friendly] = _poll_channel(friendly, channel, last_time, last_record)
            except Exception as e:
                say(f"[{friendly} ERROR] Will retry: {e!r}")
            backlog = backlog or (last_record and state[friendly][1] - last_record >= BATCH_SIZE)
        if state != before:
            _save_state(state)
        if not backlog:
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
