import os
import re
import subprocess
from collections import deque
from datetime import datetime, timedelta, timezone as datetime_timezone
from zoneinfo import ZoneInfo

from django.conf import settings
from django.utils import timezone

from .alerts import create_alert
from .models import Alert

LOG_PREDICATE = 'process == "loginwindow" AND eventMessage CONTAINS[c] "INCORRECT password"'

# New records can appear in the system log with a small delay,
# so every check also reads the end of the previous interval again.
LOG_OVERLAP = timedelta(seconds=30)

# Example: 2026-12-20 22:00:01.193 Df loginwindow[902:1c71] [...] ... INCORRECT password
EVENT_PATTERN = re.compile(r"(\S+ \S+)\s+\w+\s+(\w+)\[(\d+):.*INCORRECT password", re.IGNORECASE)


class LogsUnavailable(Exception):
    """macOS did not give us access to the authentication logs."""


def get_system_timezone():
    """Return the time zone of macOS. The log command prints time in this zone."""
    # /etc/localtime is a link to a file like /var/db/timezone/zoneinfo/Asia/Bishkek
    zone_name = os.path.realpath("/etc/localtime").split("zoneinfo/")[-1]
    return ZoneInfo(zone_name)


def read_system_log(start):
    """Return failed authentication records created after the start time as text."""
    start_utc = start.astimezone(datetime_timezone.utc).strftime("%Y-%m-%d %H:%M:%S+0000")
    result = subprocess.run(
        ["/usr/bin/log", "show", "--info", "--style", "compact",
         "--start", start_utc, "--predicate", LOG_PREDICATE],
        capture_output=True, text=True,
    )
    if "not permitted" in result.stderr or "permission" in result.stderr.lower():
        raise LogsUnavailable(f"Permission denied: {result.stderr}")
    # A successful command always prints a header, even if there are no events.
    if result.returncode != 0 or not result.stdout.startswith("Timestamp"):
        raise LogsUnavailable(f"Authentication logs unavailable: {result.stderr}")
    return result.stdout


def parse_authentication_event(line, system_timezone):
    match = EVENT_PATTERN.match(line)
    if match is None:
        raise ValueError("Parsing error: unknown log record format")
    time_text, process, pid = match.groups()
    local_time = datetime.strptime(time_text, "%Y-%m-%d %H:%M:%S.%f")
    timestamp = local_time.replace(tzinfo=system_timezone).astimezone(datetime_timezone.utc)
    return {
        "timestamp": timestamp,
        "process": process,
        # The same log record always gets the same ID.
        "event_id": f"login:{timestamp.isoformat()}:{pid}",
    }


def get_authentication_events(start):
    """Return failed authentication events in chronological order."""
    system_timezone = get_system_timezone()
    events = []
    for line in read_system_log(start).splitlines():
        if "incorrect password" in line.lower():
            events.append(parse_authentication_event(line, system_timezone))
    events.sort(key=lambda event: event["timestamp"])
    return events


def save_new_events(events):
    """Save events that are not in the database yet and return their number."""
    new_count = 0
    for event in events:
        if not Alert.objects.filter(event_id=event["event_id"]).exists():
            create_alert(
                "LOGIN_FAILED", "INFO", "Failed screen unlock attempt.", event["process"],
                timestamp=event["timestamp"], event_id=event["event_id"],
            )
            new_count += 1
    return new_count


def find_failure_series(timestamps):
    """Find series of failures with a sliding time window.

    The timestamps must be sorted. Each series is a dictionary:
    start - first failure, detected - failure that reached the limit, end - last failure.
    """
    window = deque()
    window_size = timedelta(seconds=settings.LOGIN_TIME_WINDOW)
    series_list = []
    in_series = False

    for timestamp in timestamps:
        window.append(timestamp)
        # Compare with the current event, not with the clock: events can be historical.
        while timestamp - window[0] > window_size:
            window.popleft()

        if len(window) < settings.FAILED_LOGIN_LIMIT:
            in_series = False
        elif in_series:
            series_list[-1]["end"] = timestamp
        else:
            in_series = True
            series_list.append({"start": window[0], "detected": timestamp, "end": timestamp})
    return series_list


def detect_repeated_failures():
    """Create one HIGH alert for each new series. Return the number of all series."""
    failures = Alert.objects.filter(event_type="LOGIN_FAILED").order_by("timestamp")
    series_list = find_failure_series(failures.values_list("timestamp", flat=True))

    for series in series_list:
        already_reported = Alert.objects.filter(
            event_type="LOGIN_REPEATED", timestamp__range=(series["start"], series["end"])
        ).exists()
        if not already_reported:
            message = (
                f"Multiple authentication failures detected: {settings.FAILED_LOGIN_LIMIT} "
                f"failed attempts within {settings.LOGIN_TIME_WINDOW} seconds."
            )
            create_alert(
                "LOGIN_REPEATED", "HIGH", message, "loginwindow", timestamp=series["detected"]
            )
    return len(series_list)


def import_authentication_logs(start):
    """Read the log from the start time, save new events and run the detection."""
    events = get_authentication_events(start)
    new_count = save_new_events(events)
    series_count = detect_repeated_failures()
    return len(events), new_count, series_count


def check_failed_logins(status):
    """Read only new log records. Called by the monitor command on every check."""
    check_started = timezone.now()
    # After a restart, this also reads events that happened while the monitor was stopped.
    previous_check = status.last_login_check or check_started
    import_authentication_logs(previous_check - LOG_OVERLAP)
    # This line is not reached after an error, so the same interval will be read again.
    status.last_login_check = check_started
