import os
import pwd
import stat
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone


class MonitoredDirectory(models.Model):
    path = models.CharField(max_length=1024, unique=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name_plural = "monitored directories"

    def __str__(self):
        return self.path


class MonitoredFile(models.Model):
    # This status describes only the content of the file.
    # Permission and ownership problems are found by comparing
    # the original_* and current_* fields, so one problem never hides another.
    STATUSES = [
        ("UNCHANGED", "Unchanged"),
        ("MODIFIED", "Modified"),
        ("DELETED", "Deleted"),
        ("NEW", "New"),
        ("UNAVAILABLE", "Unavailable"),
    ]

    path = models.CharField(max_length=1024, unique=True)
    directory = models.ForeignKey(
        MonitoredDirectory, on_delete=models.CASCADE, null=True, blank=True, editable=False
    )

    # Trusted baseline. It stays empty until an administrator trusts the file.
    original_hash = models.CharField(max_length=64, blank=True)
    original_permissions = models.CharField(max_length=4, blank=True)
    original_uid = models.IntegerField(null=True, blank=True)
    original_gid = models.IntegerField(null=True, blank=True)

    # State found by the last check.
    current_hash = models.CharField(max_length=64, blank=True)
    current_permissions = models.CharField(max_length=4, blank=True)
    current_uid = models.IntegerField(null=True, blank=True)
    current_gid = models.IntegerField(null=True, blank=True)

    status = models.CharField(max_length=20, choices=STATUSES, default="NEW")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_checked = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["path"]

    def __str__(self):
        return self.path

    @property
    def name(self):
        return os.path.basename(self.path)

    @property
    def status_labels(self):
        """Return every problem of the file, or ["Unchanged"] if there are none."""
        labels = []
        if self.status != "UNCHANGED":
            labels.append(self.get_status_display())
        if self.original_hash and self.status != "DELETED":
            if self.current_permissions != self.original_permissions:
                labels.append("Permission Changed")
            if self.current_uid != self.original_uid or self.current_gid != self.original_gid:
                labels.append("Ownership Changed")
        return labels or ["Unchanged"]

    @property
    def owner(self):
        try:
            return pwd.getpwuid(self.current_uid).pw_name
        except (KeyError, TypeError):
            return self.current_uid

    @property
    def original_symbolic(self):
        return symbolic_permissions(self.original_permissions)

    @property
    def current_symbolic(self):
        return symbolic_permissions(self.current_permissions)


def symbolic_permissions(permissions):
    """Convert "0644" to "rw-r--r--"."""
    if not permissions:
        return ""
    # filemode() also returns the file type as the first character. We skip it.
    return stat.filemode(int(permissions, 8))[1:]


class WatchlistProcess(models.Model):
    name = models.CharField(max_length=255, unique=True, help_text="For example: Calculator")
    description = models.CharField(max_length=255, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name_plural = "watchlist processes"

    def __str__(self):
        return self.name


class Alert(models.Model):
    SEVERITIES = [("INFO", "Info"), ("MEDIUM", "Medium"), ("HIGH", "High")]
    EVENT_TYPES = [
        ("FILE_MODIFIED", "File modified"),
        ("FILE_DELETED", "File deleted"),
        ("FILE_CREATED", "File created"),
        ("FILE_RESTORED", "File restored"),
        ("FILE_UNAVAILABLE", "File unavailable"),
        ("BASELINE_UPDATED", "Baseline updated"),
        ("PERMISSION_CHANGED", "Permission changed"),
        ("PERMISSION_RESTORED", "Permission restored"),
        ("OWNER_CHANGED", "Owner changed"),
        ("GROUP_CHANGED", "Group changed"),
        ("LOGIN_FAILED", "Login failed"),
        ("LOGIN_REPEATED", "Repeated login failures"),
        ("PROCESS_STARTED", "Process started"),
        ("PROCESS_STOPPED", "Process stopped"),
        ("WATCHLIST_PROCESS_STARTED", "Watchlist process started"),
    ]

    event_type = models.CharField(max_length=30, choices=EVENT_TYPES)
    severity = models.CharField(max_length=10, choices=SEVERITIES)
    message = models.TextField()
    source = models.CharField(max_length=1024)
    # Not auto_now_add: imported events keep the time when they really happened.
    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    # Unique ID of a system log record. It prevents importing one record twice.
    event_id = models.CharField(max_length=100, unique=True, null=True, blank=True)

    class Meta:
        ordering = ["-timestamp", "-id"]

    def __str__(self):
        return f"[{self.severity}] {self.message}"


class MonitorStatus(models.Model):
    """One row with the state of the monitor command."""

    STATES = [
        ("ACTIVE", "Active"),
        ("INACTIVE", "Inactive"),
        ("UNAVAILABLE", "Unavailable"),
        ("ERROR", "Error"),
    ]

    last_check = models.DateTimeField(null=True, blank=True)
    last_login_check = models.DateTimeField(null=True, blank=True)
    running_processes = models.IntegerField(default=0)
    monitored_files = models.IntegerField(default=0)
    file_monitor_status = models.CharField(max_length=20, choices=STATES, default="INACTIVE")
    login_monitor_status = models.CharField(max_length=20, choices=STATES, default="INACTIVE")
    process_monitor_status = models.CharField(max_length=20, choices=STATES, default="INACTIVE")
    # Explains why a module is unavailable or has an error.
    error_message = models.TextField(blank=True)

    class Meta:
        verbose_name_plural = "monitor status"

    def __str__(self):
        return "Monitor status"

    @property
    def is_running(self):
        """The monitor is running if it has updated this row recently."""
        if self.last_check is None or self.file_monitor_status == "INACTIVE":
            return False
        timeout = timedelta(seconds=settings.MONITOR_INACTIVE_TIMEOUT)
        return timezone.now() - self.last_check < timeout
