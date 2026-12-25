import psutil
from django.conf import settings

from .alerts import create_alert
from .models import WatchlistProcess


def get_running_processes():
    """Return a snapshot of processes. The key is (PID, creation time).

    A PID can be reused by another process, but not with the same creation time.
    """
    processes = {}
    for process in psutil.process_iter():
        try:
            # as_dict() returns None for a field that macOS does not allow us to read.
            info = process.as_dict(["pid", "name", "username", "status", "create_time"])
        except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
            continue
        # A zombie process has already finished its work.
        if info["status"] == psutil.STATUS_ZOMBIE:
            continue
        info["name"] = info["name"] or "unknown"
        processes[(info["pid"], info["create_time"])] = info
    return processes


def get_watchlist():
    names = WatchlistProcess.objects.filter(is_active=True).values_list("name", flat=True)
    return {name.lower() for name in names}


def check_processes(previous):
    """Compare the previous snapshot with a new one and return the new one."""
    current = get_running_processes()
    if previous is None:
        return current  # First run: existing processes are not new.

    watchlist = get_watchlist()

    for key, process in current.items():
        if key in previous:
            continue
        name = process["name"]
        message = f"started: {name} (PID {process['pid']}, user {process['username']})"
        if name.lower() in watchlist:
            message = f"Watchlisted process {message}"
            create_alert("WATCHLIST_PROCESS_STARTED", "MEDIUM", message, name)
        elif name not in settings.IGNORED_PROCESSES:
            create_alert("PROCESS_STARTED", "INFO", f"Process {message}", name)

    for key, process in previous.items():
        name = process["name"]
        if key not in current and name not in settings.IGNORED_PROCESSES:
            message = f"Process stopped: {name} (PID {process['pid']})"
            create_alert("PROCESS_STOPPED", "INFO", message, name)

    return current
