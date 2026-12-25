import fcntl
import logging
import time

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from monitoring.file_monitor import check_files
from monitoring.login_monitor import LogsUnavailable, check_failed_logins
from monitoring.models import MonitorStatus
from monitoring.process_monitor import check_processes

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Monitor files, failed logins and processes until Ctrl+C is pressed."

    def handle(self, *args, **options):
        # macOS releases this lock automatically when the command stops or crashes.
        with open(settings.BASE_DIR / "monitor.lock", "w") as lock_file:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CommandError("The monitor is already running.")
            self.run_monitor()

    def run_monitor(self):
        self.stdout.write(
            f"HIDS monitoring started. Interval: {settings.CHECK_INTERVAL} seconds. "
            "Press Ctrl+C to stop."
        )
        status, _ = MonitorStatus.objects.get_or_create(pk=1)
        processes = None
        try:
            while True:
                processes = run_checks(status, processes)
                time.sleep(settings.CHECK_INTERVAL)
        except KeyboardInterrupt:
            status.file_monitor_status = "INACTIVE"
            status.login_monitor_status = "INACTIVE"
            status.process_monitor_status = "INACTIVE"
            status.save()
            self.stdout.write("\nHIDS monitoring stopped.")


def run_checks(status, processes):
    """Run every module once. An error in one module does not stop the others."""
    errors = []

    file_count, status.file_monitor_status = run_module("File monitor", errors, check_files)
    if file_count is not None:
        status.monitored_files = file_count

    _, status.login_monitor_status = run_module(
        "Authentication monitor", errors, check_failed_logins, status
    )

    snapshot, status.process_monitor_status = run_module(
        "Process monitor", errors, check_processes, processes
    )
    if snapshot is not None:
        processes = snapshot
        status.running_processes = len(snapshot)

    error_message = "\n".join(errors)
    # Print an error once, not on every check.
    if error_message and error_message != status.error_message:
        logger.error(error_message)
    status.error_message = error_message
    status.last_check = timezone.now()
    status.save()
    return processes


def run_module(name, errors, function, *args):
    """Return the result of a check and the state of the module."""
    try:
        return function(*args), "ACTIVE"
    except LogsUnavailable as error:
        errors.append(f"{name}: {error}")
        return None, "UNAVAILABLE"
    except Exception as error:
        errors.append(f"{name}: {error}")
        return None, "ERROR"
