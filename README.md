# Host-Based Intrusion Detection System with File Integrity Monitoring

Final project for the Information Security course, AUCA.

Author: Cholponkulov Baiel

The program watches a Mac and reports three things:

- changes in selected files (content, permissions, owner);
- wrong passwords on the lock screen;
- processes that start and stop.

Events are saved in SQLite and shown on a local web page. All data comes from the real system.

The project covers two topics: **File Integrity Checker** (21) and **Simple Intrusion Detection System** (22).

![Dashboard](screenshots/dashboard.png)

## Problem

If someone changes a system file, opens access to a private file or tries to guess a password, the owner of the computer usually does not see it. This program records such events and shows which ones are dangerous.

## Research

**HIDS** (host-based intrusion detection system) checks one computer: files, logs, processes. **NIDS** checks network traffic.

**IDS** only reports a problem. **IPS** can also block it. This project is an IDS, it does not block anything.

Existing tools:

| Tool | What it does | Difference from this project |
|---|---|---|
| AIDE | Saves a database of file hashes and attributes, then compares files with it | No web page, checks only files |
| OSSEC | HIDS with log analysis and file integrity checks | Works with many computers |
| Wazuh | Security platform with agents, a server and a dashboard | Much bigger, supports real-time monitoring |

## How it works

```mermaid
flowchart LR
    F[Files] --> M[monitor command]
    L[macOS log] --> M
    P[Processes] --> M
    M --> DB[(SQLite)]
    DB --> W[Django website]
```

`python manage.py monitor` checks everything every 5 seconds. The website is a separate process that reads the same database, so monitoring works even if the browser is closed.

### File integrity

When a file is added, the program saves its SHA-256 hash, permissions and owner. This is the **baseline**, the state we trust. Then the program calculates the hash again with `sha256sum` and compares it with the baseline. A different hash means that the content was changed.

The baseline is never updated automatically, because then a bad change would become trusted. Only the administrator can update it in Django Admin.

A whole directory can also be added. New files in it get the status `New`.

### File permissions

| Number | Text | Meaning |
|---|---|---|
| 0600 | `rw-------` | Only the owner can read and write |
| 0644 | `rw-r--r--` | Everyone can read, the owner can write |
| 0666 | `rw-rw-rw-` | Everyone can read and write |
| 0755 | `rwxr-xr-x` | Everyone can read and run, the owner can write |

SHA-256 is calculated only from the content. After `chmod` the hash stays the same, so permissions and owner are checked separately.

### Failed logins

macOS writes a log record when a wrong password is entered on the lock screen. The program reads these records with `/usr/bin/log`. They do not contain the password or the user name.

One failure is an INFO event. Five failures within 60 seconds create a HIGH alert. This is a **sliding window**: for every new failure the program removes failures older than 60 seconds and counts the rest.

Older records can be imported. Each record has a unique ID, so a second import does not create duplicates.

A HIGH alert does not prove an attack. The owner could simply forget the password.

### Processes

The program compares two lists of processes, the previous one and the current one. A process is identified by its PID and creation time, because macOS can use the same PID again.

Processes from the **watchlist** create a MEDIUM event when they start.

### Severity

| Level | Events |
|---|---|
| HIGH | File modified or deleted, file writable by everyone, setuid or setgid added, owner changed, 5 failed logins in 60 seconds |
| MEDIUM | New file, other permission changes, group changed, file unavailable, watchlist process |
| INFO | File or permissions restored, baseline updated, one failed login, process started or stopped |

## Technologies

Python 3, Django 6.1, SQLite, psutil, HTML, CSS, JavaScript.

## Project structure

```text
config/                 settings and URLs
monitoring/
  models.py             database tables
  file_monitor.py       hashes, permissions, directories
  login_monitor.py      macOS log and sliding window
  process_monitor.py    processes and watchlist
  alerts.py             saves events
  admin.py              admin panel
  views.py              web pages
  tests.py              tests
  management/commands/  monitor and import_auth_logs
templates/, static/     web page files
```

Database tables: `MonitoredFile`, `MonitoredDirectory`, `WatchlistProcess`, `Alert`, `MonitorStatus`.

## Installation

Requires macOS and Python 3.12 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Create the `.env` file with a secret key:

```bash
python -c "from django.core.management.utils import get_random_secret_key as key; print('SECRET_KEY=' + key() + '\nDEBUG=True')" > .env
```

Create the database and the administrator:

```bash
python manage.py migrate
python manage.py createsuperuser
```

## Usage

Start the website and the monitor in two terminals:

```bash
python manage.py runserver
```

```bash
python manage.py monitor
```

Open <http://127.0.0.1:8000>. Files and directories are added on the **File Integrity** page, watchlist processes on the **Processes** page.

Import failed logins for the last 7 days:

```bash
python manage.py import_auth_logs --days 7
```

## Demonstration

Create a test file and add `~/hids-demo.txt` on the **File Integrity** page:

```bash
echo "hello" > ~/hids-demo.txt
chmod 600 ~/hids-demo.txt
```

After each command wait 5-10 seconds.

| Action | Result |
|---|---|
| `echo "changed" > ~/hids-demo.txt` | HIGH, file modified |
| `echo "hello" > ~/hids-demo.txt` | INFO, file restored |
| `chmod 644 ~/hids-demo.txt` | MEDIUM, permissions changed, the hash is the same |
| `chmod 600 ~/hids-demo.txt` | INFO, permissions restored |
| `rm ~/hids-demo.txt` | HIGH, file deleted |
| Create a file in a monitored directory | MEDIUM, file created |
| Open and close Calculator | INFO, process started and stopped |
| Add `Calculator` to the watchlist and open it | MEDIUM, watchlist process started |
| Run the import twice | The second run saves 0 new events |
| Press `Ctrl+C` in the monitor | Monitoring Inactive |

## Screenshots

The macOS user name was replaced with `student`.

![Files](screenshots/files.png)

![File details](screenshots/file_detail.png)

![Processes](screenshots/processes.png)

![Events](screenshots/events.png)

## Testing

```bash
python manage.py test
```

All 41 automated tests pass. The actions from the demonstration table were also checked on macOS 15.0.1.

Not checked on the real system: changing the file owner (it needs `sudo`, so there is only an automated test) and entering a new wrong password while the monitor is running.

## Security

- The website works only on `localhost` and requires an administrator account.
- The program runs without `sudo`.
- File contents, passwords and process command lines are not saved.
- Events and baselines cannot be edited in the admin panel.

## Limitations

- Changes between two checks can be missed, for example a process that runs for 2 seconds.
- The watchlist compares only process names.
- If a file was already changed before it was added, the bad version becomes the baseline.
- macOS ACL and extended attributes are not checked.
- Only wrong passwords on the lock screen are detected, not `sudo` or SSH.
- macOS deletes old log records after some time.
- An attacker with full access to the computer can change the database or stop the monitor.

## References

- [NIST SP 800-94, Guide to Intrusion Detection and Prevention Systems](https://csrc.nist.gov/pubs/sp/800/94/final)
- [NIST FIPS 180-4, Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- [AIDE](https://aide.github.io/)
- [OSSEC Syscheck](https://www.ossec.net/docs/docs/manual/syscheck/index.html)
- [Wazuh File Integrity Monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/how-it-works.html)
- [Apple, Viewing Log Messages](https://developer.apple.com/documentation/os/viewing-log-messages)
- [Django documentation](https://docs.djangoproject.com/en/6.1/)
- [Python hashlib](https://docs.python.org/3/library/hashlib.html) and [stat](https://docs.python.org/3/library/stat.html)
- [psutil documentation](https://psutil.io/)
