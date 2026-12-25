import hashlib
import os
import stat
import subprocess

from django.conf import settings
from django.utils import timezone

from .alerts import create_alert
from .models import MonitoredDirectory, MonitoredFile

SHA256SUM = "/sbin/sha256sum"


def calculate_hash(path):
    """Return the SHA-256 hash of a file."""
    with open(path, "rb") as file:
        if not os.path.exists(SHA256SUM):
            return hashlib.file_digest(file, "sha256").hexdigest()
        result = subprocess.run([SHA256SUM], stdin=file, capture_output=True, text=True)
    if result.returncode != 0:
        raise OSError(result.stderr)
    return result.stdout.split()[0]


def get_file_stat(path):
    # lstat() does not follow a symbolic link, so a file replaced by a link is noticed.
    file_stat = os.lstat(path)
    # Reading a pipe or a device could block the monitor forever.
    if not stat.S_ISREG(file_stat.st_mode):
        raise OSError("not a regular file")
    return file_stat


def get_file_permissions(file_stat):
    """Return permissions as text, for example "0644"."""
    return f"{stat.S_IMODE(file_stat.st_mode):04o}"


def create_baseline(file):
    """Save the current state of the file as its trusted state."""
    file_stat = get_file_stat(file.path)
    file.original_hash = file.current_hash = calculate_hash(file.path)
    file.original_permissions = file.current_permissions = get_file_permissions(file_stat)
    file.original_uid = file.current_uid = file_stat.st_uid
    file.original_gid = file.current_gid = file_stat.st_gid
    file.status = "UNCHANGED"
    file.last_checked = timezone.now()
    file.save()


def update_baseline(file, username):
    """Trust the current state of the file. Called only from Django Admin."""
    create_baseline(file)
    message = f"Trusted baseline updated by {username}: {file.path}"
    create_alert("BASELINE_UPDATED", "INFO", message, file.path)


def create_directory_baseline(directory):
    """Trust the files that already exist when a directory is added."""
    for path in list_files(directory.path):
        if not MonitoredFile.objects.filter(path=path).exists():
            try:
                create_baseline(MonitoredFile(path=path, directory=directory))
            except OSError:
                pass  # The file cannot be read. The next check will report it as new.


def get_active_files():
    """Skip disabled files and files from disabled directories."""
    return MonitoredFile.objects.filter(is_active=True).exclude(directory__is_active=False)


def check_files():
    """Check all active files and directories. Return the number of active files."""
    errors = []
    for file in get_active_files():
        try:
            check_file(file)
        except Exception as error:
            errors.append(f"{file.path}: {error}")

    for directory in MonitoredDirectory.objects.filter(is_active=True):
        try:
            check_directory(directory)
        except OSError as error:
            errors.append(str(error))

    if errors:
        raise RuntimeError("; ".join(errors))
    return get_active_files().count()


def check_file(file):
    file.last_checked = timezone.now()
    try:
        file_stat = get_file_stat(file.path)
        # Permissions are checked first: they are available even if we cannot read the content.
        check_permissions(file, file_stat)
        check_ownership(file, file_stat)
        check_content(file)
    except FileNotFoundError:
        if file.status != "DELETED":
            create_alert("FILE_DELETED", "HIGH", f"File deleted: {file.path}", file.path)
        file.status = "DELETED"
        file.current_hash = ""
    except OSError as error:
        if file.status != "UNAVAILABLE":
            message = f"File cannot be checked: {file.path} ({error.strerror or error})"
            create_alert("FILE_UNAVAILABLE", "MEDIUM", message, file.path)
        file.status = "UNAVAILABLE"

    # The baseline (original_* fields) is never saved here.
    file.save(update_fields=[
        "current_hash", "current_permissions", "current_uid", "current_gid",
        "status", "last_checked",
    ])


def check_content(file):
    new_hash = calculate_hash(file.path)

    if new_hash == file.original_hash:
        if file.status != "UNCHANGED":
            create_alert("FILE_RESTORED", "INFO", f"File restored: {file.path}", file.path)
        file.status = "UNCHANGED"
    else:
        # A second modification gives another hash, so it creates another alert.
        if new_hash != file.current_hash:
            create_alert("FILE_MODIFIED", "HIGH", f"File modified: {file.path}", file.path)
        # A file without a baseline stays new until the administrator trusts it.
        file.status = "MODIFIED" if file.original_hash else "NEW"

    file.current_hash = new_hash


def check_permissions(file, file_stat):
    previous = file.current_permissions
    current = get_file_permissions(file_stat)
    if current == previous:
        return

    # A new file has no baseline, so it is compared with the previous permissions.
    baseline = file.original_permissions or previous
    if current == baseline:
        event_type, severity, reason = "PERMISSION_RESTORED", "INFO", "Permissions restored"
    else:
        event_type = "PERMISSION_CHANGED"
        severity, reason = classify_permissions(baseline, current)

    message = f"{reason}: {file.path} | {previous} -> {current} | baseline {baseline}"
    create_alert(event_type, severity, message, file.path)
    file.current_permissions = current


def classify_permissions(baseline, current):
    """Return severity and explanation for permissions that differ from the baseline."""
    # Keep only the permission bits that the baseline did not have.
    added = int(current, 8) & ~int(baseline, 8)

    if added & 0o6000:
        return "HIGH", "File received setuid or setgid permission"
    if added & 0o002:
        return "HIGH", "File became writable by everyone"
    if added & 0o111:
        return "MEDIUM", "File became executable"
    if added & 0o044:
        return "MEDIUM", "File became readable by additional users"
    return "MEDIUM", "File permissions changed"


def check_ownership(file, file_stat):
    if file_stat.st_uid != file.current_uid:
        message = f"File owner changed: {file.path} | UID {file.current_uid} -> {file_stat.st_uid}"
        create_alert("OWNER_CHANGED", "HIGH", message, file.path)
        file.current_uid = file_stat.st_uid

    if file_stat.st_gid != file.current_gid:
        message = f"File group changed: {file.path} | GID {file.current_gid} -> {file_stat.st_gid}"
        create_alert("GROUP_CHANGED", "MEDIUM", message, file.path)
        file.current_gid = file_stat.st_gid


def list_files(directory_path):
    """Return paths of regular files in the directory and its subdirectories."""
    os.listdir(directory_path)  # os.walk() hides errors, this call raises them.

    paths = []
    for folder, subfolders, names in os.walk(directory_path):
        # Changing this list in place tells os.walk() which folders to skip.
        subfolders[:] = [name for name in subfolders if name not in settings.EXCLUDED_NAMES]
        for name in names:
            path = os.path.join(folder, name)
            is_regular = os.path.isfile(path) and not os.path.islink(path)
            if is_regular and name not in settings.EXCLUDED_NAMES:
                paths.append(path)
    return paths


def check_directory(directory):
    """Find files that appeared in a monitored directory."""
    for path in list_files(directory.path):
        if not MonitoredFile.objects.filter(path=path).exists():
            save_new_file(MonitoredFile(path=path, directory=directory))


def save_new_file(file):
    """Save a new file without a baseline: it is not trusted automatically."""
    file_stat = get_file_stat(file.path)
    file.current_permissions = get_file_permissions(file_stat)
    file.current_uid = file_stat.st_uid
    file.current_gid = file_stat.st_gid
    file.last_checked = timezone.now()
    try:
        file.current_hash = calculate_hash(file.path)
    except OSError:
        pass  # The next check will mark the file as unavailable.
    file.save()
    create_alert("FILE_CREATED", "MEDIUM", f"New file created: {file.path}", file.path)
