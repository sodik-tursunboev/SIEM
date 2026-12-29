# Mini SIEM

A full detection-and-response platform built from scratch in Python: multi-source log ingestion (Windows, Linux, Sysmon, remote forwarders), 35 correlation-based detection rules plus a Sigma engine, automatic attack-chain correlation, SOAR-style automated response, full case management, role-based access control, a real threat-hunting query language, and AI-assisted triage — with an enterprise-style redesigned UI (left sidebar nav, dense data tables, restrained severity-driven color).

> Built as a hands-on portfolio project. Every feature was tested against real attack simulations before being considered done — including a real, exploitable stored XSS that was found and fixed by actually attempting the attack, not just reviewing the code, and detection rules validated against real Atomic Red Team test runs.

## Screenshots

**Dashboard** — live alert feed, real-time charts, MITRE-tagged alerts, AI-Summary
<img width="1916" height="873" alt="DASHBOARD" src="https://github.com/user-attachments/assets/c15f440a-b827-477b-bff6-b87b4f387003" />


**Sentinel BAS — Detection Validation** — measured MITRE ATT&CK coverage, not a manual guess
<img width="1910" height="870" alt="BAS" src="https://github.com/user-attachments/assets/0fea9d6c-fe80-4106-b84f-cf244b66ead9" />

[Full coverage report (PDF)](Sentinel_BAS_Coverage_Report.pdf)

**Attack Chain Correlation** — multi-stage attacks automatically clustered into one incident
<img width="1902" height="878" alt="CHAINS" src="https://github.com/user-attachments/assets/4328aae5-cb5a-4591-b181-716bfa8694fe" />


**Detection Rules** — all 35 rules with live hit counts and enable/disable control
<img width="1917" height="890" alt="RULES" src="https://github.com/user-attachments/assets/0cb77c10-a626-412d-b561-e14529bcf176" />


**SOAR** — queued response actions with human approval and safety guardrails
<img width="1895" height="867" alt="SOAR" src="https://github.com/user-attachments/assets/8f71cad1-3783-4e06-8575-22b0fd29c029" />


## What it does

**Detection — 35 rules + Sigma engine**

*Core Windows:* Brute Force, Password Spraying, Account Lockout, Privilege Escalation, Audit Log Cleared, Suspicious Process, Suspicious PowerShell, New Scheduled Task, New Service, USB Device, Kerberoasting

*Advanced Windows/Sysmon:* Suspicious Parent-Child Process (Office→Shell), PowerShell Downgrade Attack, PowerShell Obfuscation, AMSI Bypass, Suspicious LSASS Access (real access-mask check, not just keyword matching), Process Injection (CreateRemoteThread), DNS Tunneling

*Discovery/Lateral/Persistence:* Discovery Command Burst, Living-off-the-Land Binary Abuse, Registry Run Key Persistence, Indicator Removal (log deletion), Remote Service Execution, Shadow Copy/Backup Deletion, Unsecured Credential Search, Process Masquerading

*Linux:* SSH Brute Force, Privilege Escalation, Suspicious Sudo Command, New User, Added to Privileged Group

*Behavioral:* Unusual Login Hour, New Source IP (no ML library — per-user baselining)

*Platform security:* SIEM Login Brute Force — watches attacks against the SIEM's own login

*Plus:* IOC Watchlist matching, and a full Sigma rule engine (industry-standard YAML format)

Every alert is MITRE ATT&CK-tagged automatically.

**Attack Chain Correlation** — 3+ distinct rule types firing for the same user/IP within 60 minutes auto-cluster into one incident. One click creates a case with every alert in the chain attached as evidence.

**Rule Management** — every rule shown with severity, MITRE mapping, hit count, last-triggered time, and a live enable/disable toggle. Disabling a rule actually stops it from firing.

**Investigation**
- Threat Hunting — free text plus a real query language (`eventid:4625 AND username:Administrator`, wildcards, quoted values)
- 8 built-in one-click Threat Hunt Queries (Failed Logins, PowerShell, Kerberos Tickets, Golden Ticket, LSASS Access, etc.) plus save your own
- MITRE ATT&CK Heatmap, Attack Timeline, Asset Inventory, Risk Scoring, IOC Watchlist

**Case Management** — INC-001 style numbered cases: status, priority, assignment, evidence (auto-pulls real alert details), investigation notes, resolution tracking.

**SOAR** — alerts matching a playbook queue a block-IP/disable-account action. Nothing fires automatically; every action needs one-click analyst approval, and hard safety guardrails apply regardless of approval.

**Access Control** — session login, three roles (Viewer/Analyst/Admin), brute-force lockout on the login itself (5 failures/15 min) — with failed attempts fed through the same detection pipeline as everything else.

**Reporting & AI** — PDF reports (daily/weekly), AI incident summaries (Anthropic or Groq), email alerts, CSV export everywhere.

**Ingestion**
- Local Windows Event Log (Security + System) and **Sysmon** (Process Create, Process Access, Process Injection, DNS Query)
- Linux syslog (SSH, sudo, su, useradd/usermod)
- Remote forwarder agent (Security/System/Sysmon, via PowerShell + Get-WinEvent — no pywin32 needed on the remote machine)

**Security hardening** — a full XSS audit across every page, found and fixed a real stored XSS (Sigma rule titles rendered unescaped), verified by actually exploiting it before and after the fix.

## Architecture

```
Windows Event Log ---\                                      +-------------------+
Linux syslog ---------+--> collector/listener --> rules.py --| MITRE tagging     |
Sysmon --------------/                                        | Sigma matching    |
Remote forwarder(s) -/          |                              | Anomaly detection |
                                 v                              | SOAR playbooks    |
                          SQLite (siem.db)                      | Chain correlation |
                                 |                               +-------------------+
                                 v
                    Flask app (session auth + RBAC)
                                 |
      +--------------+----------+----------+--------------+
      v              v          v          v              v
  Dashboard    Threat Hunting  Cases /   SOAR / Rules   Reports / AI
  + Chains      + Saved         Chains    Management      Summaries
                 Queries
```
Desktop Build & Hardening

Desktop Application

The SIEM ships as a standalone Windows executable. No Python installation required on the target machine.

build.bat          →  dist\MiniSIEM.exe

Double-click the executable: a console window streams live detections and the dashboard opens in the browser automatically.

Full documentation: DOCUMENTATION.md

The bug that made this worth doing

Five modules resolved file paths relative to their own source file:

python
DB_PATH = os.path.join(os.path.dirname(__file__), "siem.db")

Correct when running python app.py. Wrong inside a frozen executable.

PyInstaller unpacks its bundle into a temporary directory exposed as sys._MEIPASS, and the operating system deletes that directory when the process exits. The application would have launched, ingested events, raised alerts, and displayed a fully working dashboard — then destroyed its own database on close. Every time. With no error message at any point.

A crash would have been easier to find.

The fix separates two categories of path. resource_path() for read-only files shipped inside the bundle (templates, static assets, sigma rules). data_path() for everything the application writes, resolved to %LOCALAPPDATA%\MiniSIEM on Windows and the platform equivalent elsewhere.

A side effect worth noting: running from source now also writes outside the project folder, so siem.db stays out of the repository by construction rather than by .gitignore entry.

Platform constraint

Gunicorn cannot run on Windows — it depends on fork(), which the platform does not provide. The desktop build uses waitress, a production WSGI server that runs on Windows and freezes cleanly. The hosted configuration keeps gunicorn, where the target is Linux.

Security Hardening

The application was audited against a 20-item web application security checklist.

Already implemented (11): environment-variable secrets, gitignored keys, server-side session auth, three-tier RBAC, field whitelisting against mass assignment, hashed passwords, login lockout plus per-IP rate limiting, parameterized queries, enumerated input validation, Jinja2 autoescaping, no upload routes.

Added: session cookie hardening (HttpOnly, SameSite=Lax, env-gated Secure, 8-hour lifetime) and six response security headers applied to every route via after_request — CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, and HSTS when TLS is enabled.

Not applicable (3): publishable database keys, row-level security and managed bot protection assume a Supabase/Next.js stack. This is SQLite with application-layer RBAC.

A defect caught before shipping

The Content-Security-Policy was first written as script-src 'self' — the textbook-correct directive, which would have broken the entire dashboard. All 18 templates carry inline <script> blocks; the browser would have refused to execute every one of them.

'unsafe-inline' was added back with the tradeoff documented in the source rather than left implicit. This genuinely weakens CSP's XSS containment. The remaining directives still held: no external script origins, no framing, no object/embed, base-uri locked.

Documenting a limitation is not the same as fixing it. It is fixed now: every page's own scripts carry a nonce that changes with each response, inline handlers are gone, and 'unsafe-inline' is no longer in script-src. It stays in style-src, where it can deface a page but not run code.

Dependency scanning

pip-audit against the original pins:

flask     3.0.3   PYSEC-2026-2151   → 3.1.3
requests  2.32.3  PYSEC-2026-1872   → 2.32.4
requests  2.32.3  PYSEC-2026-2275   → 2.33.0

Resolved. A later scan in December 2026 found that reportlab's dependency Pillow, pinned at 11.0.0, had many published advisories. None was reachable here, because the app opens no images. It is now 13.0.0, with one open advisory (CVE-2026-137940) that has no fixed release yet.

Hosted deployment

Setting SIEM_PUBLIC_DEMO=1 changes two behaviours:

The ingest endpoint is not registered at all — not merely locked down. Its only auth is a shared secret in a plaintext header, and a public /api/ingest/event invites fabricated alerts into a demo everyone is viewing. No endpoint means nothing to attack, no key to leak, no rate limit to tune.

Default credentials are refused. The application will not start unless SIEM_ADMIN_PASSWORD is set to at least 12 characters. A separate Viewer-level demo account is created whose credentials are safe to publish — read-only across dashboards, logs and alerts, with no ability to triage, modify, run SOAR actions, or manage users.

## Tech stack

Python, Flask, SQLite, Chart.js, reportlab (PDF), PyYAML (Sigma), vanilla JS — no frontend framework, deliberate choice. UI: IBM Plex Mono (data) + IBM Plex Sans (UI chrome), left sidebar nav.

## Sentinel BAS — Detection Validation Engine

The question every detection rule eventually has to answer isn't "did I write this rule" — it's "does it actually catch the thing it's supposed to catch, in time." Sentinel BAS answers that with a number instead of a guess.

It drives [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) against the live lab, records exactly when each technique started and ended, and automatically checks whether a matching alert appeared — matched by MITRE technique (hierarchy-aware: a test for `T1003` correctly credits an alert tagged `T1003.001`), scoped to the same host, and scored by timing: within 60 seconds is **Detected**, within 5 minutes is **Delayed**, nothing by then is **Missed**.

**Real result from a full run against the live lab: 70% coverage — 7 Detected, 0 Delayed, 3 Missed, 0 stuck Pending.**

A Missed result isn't automatically a detection gap. There are three distinct reasons a technique can miss, and they mean different things:

1. **The attack never actually ran** (missing external tooling, no internet in an isolated lab) — not a detection gap, just an environmental limitation of the simulation itself
2. **The attack ran but didn't reproduce the exact condition the rule targets** — for example, the Kerberoasting Atomic test negotiated modern AES encryption against built-in system SPNs (after LDAP enumeration failed and it fell back to defaults) rather than the weak RC4 condition against custom service accounts that real Kerberoasting — and this rule — specifically target. A legitimate finding about the simulation, not the rule.
3. **The attack ran, matched the rule's conditions, and still nothing fired** — a genuine gap worth fixing

All 3 misses in this run were reasons 1 and 2, not 3.

Building this also surfaced and fixed three separate, previously-undiscovered bugs in the log pipeline: a Windows event field (`TicketEncryptionType`) that was never being extracted from Kerberos ticket events at all, meaning the Kerberoasting rule was structurally unable to fire regardless of what actually happened on the wire; and a self-noise problem where the forwarder was faithfully logging its own polling process and its own HTTP calls to the SIEM, flooding real telemetry with thousands of self-referential log entries.

`bas_runner.ps1` runs the full technique plan end to end and reports live status; `/bas` shows the running coverage dashboard.

## Quickstart

```bash
git clone <your-repo-url>
cd mini-siem
pip install -r requirements.txt
python app.py demo        # simulated data, works on any OS
python app.py windows     # real Windows Event Log + Sysmon collection (run as Administrator)
```

Open `http://127.0.0.1:5000`. First login: `admin`, with the random password that the console window shows at the first start (also in `initial_admin_password.txt` in the data folder until you change it under My Account). Set `SIEM_ADMIN_PASSWORD` to choose it yourself.

Optional environment variables:
```bash
ANTHROPIC_API_KEY=sk-ant-...      # enables AI incident summaries
SIEM_AI_PROVIDER=groq             # switch to Groq's free tier instead
GROQ_API_KEY=gsk_...
SIEM_INGEST_KEY=...               # shared secret for remote forwarders (auto-generated if unset)
```

## Remote forwarding setup

The SIEM listens on its own computer only. Start it with `SIEM_HOST=0.0.0.0` to receive events from VMs on a private lab network; for any other network put HTTPS in front ([how](DOCUMENTATION.md#73-receiving-events-from-other-machines)).

Copy `forwarder.py` alone to any remote Windows machine (VM, server) — no other project files needed there.

```bash
pip install requests   # only dependency - no pywin32 required
set SIEM_URL=http://<main-SIEM-IP>:5000
set SIEM_INGEST_KEY=<from ingest_key.txt on the main SIEM>
python forwarder.py    # run as Administrator
```

It remembers how far it got (`forwarder_state.json` beside it), so what happened while it was stopped is sent at the next start.

Forwards Security, System, and Sysmon (if installed) via PowerShell's `Get-WinEvent` — reliable structured field extraction, no native message-formatting quirks.

## Project structure

```
mini_siem/
├── app.py                      # Flask routes, auth wiring, blueprint registration
├── auth.py                     # login/session/RBAC
├── database.py                 # SQLite schema + all queries
├── rules.py                    # core detection engine + rule registry (35 rules)
├── linux_rules.py              # SSH/sudo/su detection
├── anomaly.py                  # behavioral baselining
├── sigma_rules.py              # Sigma YAML rule engine
├── soar.py                     # response playbooks + execution
├── correlation.py              # attack chain correlation
├── cases.py                    # case management
├── rule_management.py          # rule registry API/page
├── query_lang.py                # threat hunting query language
├── saved_queries.py              # saved hunt query presets
├── collector.py                    # Windows Event Log + Sysmon reader
├── syslog_listener.py                # Linux syslog receiver
├── ingest.py                          # remote forwarder API
├── forwarder.py                        # standalone VM agent (PowerShell-based)
├── report.py                            # PDF report generation
├── ai_summary.py                         # AI incident summaries
├── notifier.py                            # email alerting
├── sigma_rules/                            # example Sigma YAMLs
├── templates/                               # Jinja2 HTML (sidebar-nav enterprise UI)
└── static/                                   # style.css + utils.js (+ chart.min.js, see above)
```

## Known limitations

- SQLite — not built for high-volume production log ingestion or concurrent writes at scale
- HTTP, not HTTPS — fine on an isolated lab/VM network, not for anything internet-facing
- Sigma support covers the condition grammar (and, or, not, parentheses, `1 of`, `all of`) and the common field modifiers, not the full specification. A rule that uses anything else is refused with a reason instead of being half-evaluated
- The test suite (`python -m unittest discover -s tests`) checks the logic with synthetic events. It does not replace a run against a real machine: Sysmon collection and the attack runner are only tested by hand
- Single-node — no clustering or horizontal scaling
- Account lockout carries the same tradeoff every lockout policy does: an attacker who knows a valid username could deliberately trigger it as denial-of-service against that user

## Author

Built by **Sodik Tursunboev**. The case study, with screenshots and the detection-validation run, is at [sodik.eu/projects/siem](https://sodik.eu/projects/siem/), and the story of what broke along the way is in [the write-up](https://sodik.eu/writing/i-built-my-own-siem-from-scratch-heres-what-broke-and-what-i-learned-fixing-it/).

## License

MIT. See [LICENSE](LICENSE).
