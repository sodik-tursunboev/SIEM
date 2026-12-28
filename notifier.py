"""
notifier.py
-----------
Sends an email when an alert at or above a configured severity fires.
Configure via environment variables (see README) or edit the defaults
below directly. If SMTP isn't configured, this quietly does nothing -
email alerts are optional, not required for the rest of the app to work.

Usage: call notify_if_needed(alert_dict) right after an alert is inserted.
It returns at once; one background thread does the sending.
"""

import os
import queue
import smtplib
import ssl
import threading
from email.mime.text import MIMEText

SMTP_HOST = os.environ.get("SIEM_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SIEM_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SIEM_SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SIEM_SMTP_PASSWORD", "")
ALERT_FROM = os.environ.get("SIEM_ALERT_FROM", SMTP_USER)
ALERT_TO = os.environ.get("SIEM_ALERT_TO", "")
MIN_SEVERITY = os.environ.get("SIEM_ALERT_EMAIL_MIN_SEVERITY", "Critical").strip().capitalize()

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# Events are evaluated one after another, so waiting for the mail server there
# would stop detection for up to 10 seconds per alert. Limited, so that a flood
# of alerts can't fill the memory: the alerts themselves are in the database.
_queue = queue.Queue(maxsize=100)
_worker_lock = threading.Lock()
_worker = None


def is_configured():
    return bool(SMTP_HOST and SMTP_USER and SMTP_PASSWORD and ALERT_TO)


def notify_if_needed(alert: dict):
    """Sends an email if this alert's severity meets the configured
    threshold AND SMTP is actually configured. Never raises - a failed
    email send should never take down log collection."""
    if not is_configured():
        return
    if SEVERITY_RANK.get(alert.get("severity"), 0) < SEVERITY_RANK.get(MIN_SEVERITY, 4):
        return

    # A Sigma title may contain line breaks, which a mail header may not.
    rule_name = " ".join(str(alert.get("rule_name") or "").split())
    subject = f"[Mini SIEM] {alert['severity']} alert: {rule_name}"
    body = (
        f"Severity: {alert['severity']}\n"
        f"Rule: {rule_name}\n"
        f"Time: {alert.get('timestamp', '')}\n"
        f"User: {alert.get('related_user') or '-'}\n"
        f"IP: {alert.get('related_ip') or '-'}\n"
        f"MITRE: {alert.get('mitre_id') or '-'} ({alert.get('mitre_technique') or '-'})\n\n"
        f"{alert.get('description', '')}\n\n"
        f"-- Mini SIEM, http://127.0.0.1:5000"
    )

    try:
        _queue.put_nowait((subject, body))
    except queue.Full:
        print(f"[NOTIFIER] Too many alerts waiting to be emailed, not sent: {subject}")
        return
    _start_worker()


def _start_worker():
    global _worker
    with _worker_lock:
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_send_waiting, name="notifier", daemon=True)
            _worker.start()


def _send_waiting():
    while True:
        _send(*_queue.get())


def _send(subject: str, body: str):
    try:
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = ALERT_FROM
        msg["To"] = ALERT_TO
        context = ssl.create_default_context()
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.starttls(context=context)
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(ALERT_FROM, [ALERT_TO], msg.as_string())
        print(f"[NOTIFIER] Emailed alert to {ALERT_TO}: {subject}")
    except Exception as e:
        print(f"[NOTIFIER] Failed to send email alert: {e}")
