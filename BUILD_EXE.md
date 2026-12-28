# Building MiniSIEM.exe

## One-time setup
Install Python 3.11 or 3.12 from python.org — tick **"Add Python to PATH"**
during install.

## Build
Open a normal Command Prompt in the project folder and run:

    build.bat

Takes 1–3 minutes. Result: **`dist\MiniSIEM.exe`**

## Using it
Double-click `MiniSIEM.exe`. A console window opens showing live
detections, and your browser opens the dashboard automatically.

First login: `admin` with the random password shown in the console window at
the first start. Until you change it (My Account page) it is also in
`initial_admin_password.txt` in the data folder below.

**To collect the Security log (logons, new accounts, process starts), right-click
and choose "Run as administrator".** Without it Windows refuses access to that
log: the console says so, and only the System log is collected.

The dashboard is reachable from this computer only. The syslog receiver is not:
it listens on UDP port 5514 on every network interface, and anyone who can reach
it can send it lines. If no other device sends syslog to it, close it with
`set SIEM_SYSLOG_BIND=127.0.0.1` before starting.

## Where your data lives
    %LOCALAPPDATA%\MiniSIEM\

Contains `siem.db` (with `siem.db-wal` and `siem.db-shm` while it runs - copy
all three, or close the program first), `instance_secret.key`, `ingest_key.txt`, `reports\`.
This folder persists across rebuilds — delete it to start fresh.

## Modes
By default the exe collects from the real Windows Event Log. To run with
simulated data instead:

    set SIEM_MODE=demo
    MiniSIEM.exe

## Sharing it
`MiniSIEM.exe` is fully self-contained — no Python needed on the target
machine. Expect ~40–60 MB.

**Expect a SmartScreen warning** on other people's machines: "Windows
protected your PC". This is normal for unsigned executables, not a sign
anything is wrong. Users click *More info → Run anyway*. Removing the
warning requires a code-signing certificate (~$100–400/year), which is
not worth it for a portfolio project — but knowing *why* it appears is
worth mentioning if it comes up in an interview.
