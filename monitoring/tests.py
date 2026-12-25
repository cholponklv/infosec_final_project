import hashlib
import logging
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone as datetime_timezone
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfo

import psutil
from django.contrib.admin.helpers import ACTION_CHECKBOX_NAME
from django.contrib.auth.models import User
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from . import file_monitor, login_monitor, process_monitor
from .alerts import create_alert
from .management.commands.monitor import run_checks
from .models import Alert, MonitoredDirectory, MonitoredFile, MonitorStatus, WatchlistProcess

BISHKEK = ZoneInfo("Asia/Bishkek")
LOG_HEADER = "Timestamp               Ty Process[PID:TID]\n"


def setUpModule():
    logging.disable(logging.CRITICAL)


def tearDownModule():
    logging.disable(logging.NOTSET)


def alert_types():
    """Return event types in the order in which the alerts were created."""
    return list(Alert.objects.order_by("id").values_list("event_type", flat=True))


def log_line(time_text):
    return (
        f"{time_text} Df loginwindow[902:1c71] [com.apple.loginwindow.logging:Standard] "
        "-[LWDefaultScreenLockUI authFailWithMessage:] | enter. INCORRECT password\n"
    )


class TemporaryDirectoryTestCase(TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name).resolve()

    def make_file(self, name="my file.txt", text="original", permissions=0o600):
        path = self.folder / name
        path.write_text(text)
        path.chmod(permissions)
        return path

    def monitor_file(self, path):
        file = MonitoredFile(path=str(path))
        file_monitor.create_baseline(file)
        return file

    def check(self, file):
        file.refresh_from_db()
        file_monitor.check_file(file)
        file.refresh_from_db()


class FileIntegrityTests(TemporaryDirectoryTestCase):
    def test_hash_is_correct(self):
        path = self.make_file(text="abc")
        empty = self.make_file(name="empty", text="")
        # Known SHA-256 value of the text "abc" (FIPS 180 example).
        expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.assertEqual(file_monitor.calculate_hash(path), expected)
        with patch.object(file_monitor, "SHA256SUM", "/no/such/tool"):  # hashlib is used
            self.assertEqual(file_monitor.calculate_hash(path), expected)
        self.assertEqual(file_monitor.calculate_hash(empty), hashlib.sha256(b"").hexdigest())

    def test_baseline_and_unchanged_file(self):
        file = self.monitor_file(self.make_file())
        self.check(file)
        self.assertEqual(file.original_hash, hashlib.sha256(b"original").hexdigest())
        self.assertEqual(file.original_permissions, "0600")
        self.assertEqual(file.original_uid, os.getuid())
        self.assertEqual(file.status_labels, ["Unchanged"])
        self.assertEqual(alert_types(), [])

    def test_modified_twice_and_restored(self):
        path = self.make_file()
        file = self.monitor_file(path)
        baseline = file.original_hash

        path.write_text("changed")
        self.check(file)
        self.check(file)  # The same state must not create another alert.
        self.assertEqual(alert_types(), ["FILE_MODIFIED"])
        self.assertEqual(Alert.objects.get().severity, "HIGH")
        self.assertEqual(file.original_hash, baseline)

        path.write_text("changed again")
        self.check(file)
        path.write_text("original")
        self.check(file)
        self.check(file)
        self.assertEqual(alert_types(), ["FILE_MODIFIED", "FILE_MODIFIED", "FILE_RESTORED"])
        self.assertEqual(file.status_labels, ["Unchanged"])

    def test_deleted_and_created_again(self):
        path = self.make_file()
        file = self.monitor_file(path)
        path.unlink()
        self.check(file)
        self.check(file)
        self.assertEqual(alert_types(), ["FILE_DELETED"])
        self.assertEqual(file.status_labels, ["Deleted"])

        self.make_file(text="fake", permissions=0o644)
        self.check(file)
        self.assertEqual(alert_types(), ["FILE_DELETED", "PERMISSION_CHANGED", "FILE_MODIFIED"])
        self.assertEqual(file.status_labels, ["Modified", "Permission Changed"])

    def test_unreadable_file(self):
        path = self.make_file()
        file = self.monitor_file(path)
        path.chmod(0o000)
        self.check(file)
        self.check(file)
        # The content is unavailable, but the permission change is still detected.
        self.assertEqual(alert_types(), ["PERMISSION_CHANGED", "FILE_UNAVAILABLE"])
        self.assertEqual(file.status_labels, ["Unavailable", "Permission Changed"])
        path.chmod(0o600)
        self.check(file)
        self.assertEqual(file.status_labels, ["Unchanged"])

    def test_file_replaced_by_link_or_pipe(self):
        path = self.make_file()
        file = self.monitor_file(path)
        path.unlink()
        path.symlink_to(self.make_file(name="target"))
        self.check(file)
        self.assertEqual(file.status, "UNAVAILABLE")
        path.unlink()
        os.mkfifo(path)
        self.check(file)  # Must not wait for the pipe forever.
        self.assertEqual(alert_types(), ["FILE_UNAVAILABLE"])

    def test_update_baseline(self):
        path = self.make_file()
        file = self.monitor_file(path)
        path.write_text("changed")
        self.check(file)
        file_monitor.update_baseline(file, "admin")
        self.check(file)
        self.assertEqual(file.status_labels, ["Unchanged"])
        self.assertEqual(alert_types(), ["FILE_MODIFIED", "BASELINE_UPDATED"])


class DirectoryTests(TemporaryDirectoryTestCase):
    def setUp(self):
        super().setUp()
        self.make_file(name="existing.txt")
        self.directory = MonitoredDirectory.objects.create(path=str(self.folder))
        file_monitor.create_directory_baseline(self.directory)

    def test_new_file_is_not_trusted(self):
        file_monitor.check_files()
        self.assertEqual(alert_types(), [])  # Existing files are not new.

        path = self.make_file(name="new.txt")
        file_monitor.check_files()
        file_monitor.check_files()
        file = MonitoredFile.objects.get(path=str(path))
        self.assertEqual(alert_types(), ["FILE_CREATED"])
        self.assertEqual(Alert.objects.get().severity, "MEDIUM")
        self.assertEqual(file.original_hash, "")
        self.assertEqual(file.status_labels, ["New"])

        path.write_text("changed")
        file_monitor.check_files()
        path.unlink()
        file_monitor.check_files()
        self.assertEqual(alert_types(), ["FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED"])

    def test_unreadable_new_file(self):
        self.make_file(name="secret.txt", permissions=0o000)
        for _ in range(3):
            file_monitor.check_files()
        self.assertEqual(alert_types(), ["FILE_CREATED", "FILE_UNAVAILABLE"])

    def test_links_and_excluded_names_are_skipped(self):
        (self.folder / "link").symlink_to("/etc/hosts")
        (self.folder / "folder link").symlink_to("/etc")
        (self.folder / ".git").mkdir()
        self.make_file(name=".git/config")
        os.mkfifo(self.folder / "pipe")
        (self.folder / "sub folder").mkdir()
        nested = self.make_file(name="sub folder/nested.txt")
        expected = [str(self.folder / "existing.txt"), str(nested)]
        self.assertEqual(file_monitor.list_files(str(self.folder)), expected)

    def test_disabled_directory_is_not_checked(self):
        self.assertEqual(file_monitor.check_files(), 1)
        self.directory.is_active = False
        self.directory.save()
        (self.folder / "existing.txt").write_text("changed")
        self.make_file(name="new.txt")
        self.assertEqual(file_monitor.check_files(), 0)
        self.assertEqual(alert_types(), [])

    def test_unavailable_directory(self):
        self.directory.path = "/does/not/exist"
        self.directory.save()
        with self.assertRaisesRegex(RuntimeError, "/does/not/exist"):
            file_monitor.check_files()


class PermissionTests(TemporaryDirectoryTestCase):
    def test_change_and_restore(self):
        path = self.make_file(permissions=0o600)
        file = self.monitor_file(path)
        path.chmod(0o644)
        self.check(file)
        self.check(file)
        alert = Alert.objects.get()
        self.assertEqual((alert.event_type, alert.severity), ("PERMISSION_CHANGED", "MEDIUM"))
        self.assertIn("0600 -> 0644", alert.message)
        # chmod changes metadata only, so the hash is still the same.
        self.assertEqual(file.current_hash, file.original_hash)
        self.assertEqual(file.current_symbolic, "rw-r--r--")
        self.assertEqual(file.status_labels, ["Permission Changed"])

        path.chmod(0o600)
        self.check(file)
        self.assertEqual(alert_types(), ["PERMISSION_CHANGED", "PERMISSION_RESTORED"])
        self.assertEqual(file.status_labels, ["Unchanged"])

    def test_classification(self):
        cases = [
            ("0644", "0666", "HIGH", "writable by everyone"),
            ("0755", "4755", "HIGH", "setuid"),
            ("0644", "0755", "MEDIUM", "executable"),
            ("0600", "0644", "MEDIUM", "readable by additional users"),
            ("0644", "0600", "MEDIUM", "permissions changed"),
        ]
        for baseline, current, expected_severity, expected_reason in cases:
            with self.subTest(baseline=baseline, current=current):
                severity, reason = file_monitor.classify_permissions(baseline, current)
                self.assertEqual(severity, expected_severity)
                self.assertIn(expected_reason, reason)

    def test_content_and_permissions_together(self):
        path = self.make_file()
        file = self.monitor_file(path)
        path.write_text("changed")
        path.chmod(0o666)
        self.check(file)
        self.assertEqual(alert_types(), ["PERMISSION_CHANGED", "FILE_MODIFIED"])
        self.assertEqual(file.status_labels, ["Modified", "Permission Changed"])

        path.write_text("original")
        self.check(file)
        self.assertEqual(file.status_labels, ["Permission Changed"])

    def test_ownership(self):
        # Changing a real owner requires root, so the test replaces the saved owner.
        file = self.monitor_file(self.make_file())
        uid, gid = file.original_uid, file.original_gid
        MonitoredFile.objects.update(
            original_uid=uid + 1, current_uid=uid + 1, original_gid=gid + 1, current_gid=gid + 1
        )
        self.check(file)
        self.check(file)
        self.assertEqual(alert_types(), ["OWNER_CHANGED", "GROUP_CHANGED"])
        severities = Alert.objects.order_by("id").values_list("severity", flat=True)
        self.assertEqual(list(severities), ["HIGH", "MEDIUM"])
        self.assertEqual(file.status_labels, ["Ownership Changed"])


class AuthenticationTests(TestCase):
    start = datetime(2026, 1, 10, 12, 0, tzinfo=datetime_timezone.utc)

    def make_events(self, seconds):
        """Create events that happened the given number of seconds after the start."""
        events = []
        for second in seconds:
            timestamp = self.start + timedelta(seconds=second)
            events.append(
                {
                    "timestamp": timestamp,
                    "process": "loginwindow",
                    "event_id": f"login:{timestamp.isoformat()}:1",
                }
            )
        return events

    def process(self, seconds):
        login_monitor.save_new_events(self.make_events(seconds))
        return login_monitor.detect_repeated_failures()

    def count(self, event_type):
        return Alert.objects.filter(event_type=event_type).count()

    def test_parse_confirmed_format(self):
        event = login_monitor.parse_authentication_event(
            log_line("2026-12-20 22:00:01.193"), BISHKEK
        )
        self.assertEqual(
            event["timestamp"],
            datetime(2026, 12, 20, 16, 0, 1, 193000, tzinfo=datetime_timezone.utc),
        )
        self.assertEqual(event["process"], "loginwindow")
        with self.assertRaisesRegex(ValueError, "Parsing error"):
            login_monitor.parse_authentication_event("unknown format", BISHKEK)

    def test_single_failure(self):
        self.process([0])
        alert = Alert.objects.get()
        self.assertEqual((alert.event_type, alert.severity), ("LOGIN_FAILED", "INFO"))
        self.assertEqual(alert.timestamp, self.start)

    def test_sliding_window(self):
        cases = [
            ([0, 1, 2, 3, 4], 1),
            ([0, 15, 30, 45, 60], 1),  # Exactly 60 seconds is inside the window.
            ([0, 15, 30, 45, 61], 0),
            ([0, 50, 55, 58, 62, 65], 1),  # The window moves: 50-65 has five events.
            ([0, 1, 2, 3, 4, 5, 6, 7], 1),
            ([0, 1, 2, 3, 4, 300, 301, 302, 303, 304], 2),
        ]
        for seconds, expected in cases:
            with self.subTest(seconds=seconds):
                timestamps = [event["timestamp"] for event in self.make_events(seconds)]
                self.assertEqual(len(login_monitor.find_failure_series(timestamps)), expected)

    def test_no_repeated_alerts(self):
        self.process([0, 1, 2, 3, 4])
        self.process([0, 1, 2, 3, 4])
        self.process([5, 6])  # The same series continues.
        self.assertEqual(self.count("LOGIN_FAILED"), 7)
        self.assertEqual(self.count("LOGIN_REPEATED"), 1)
        alert = Alert.objects.get(event_type="LOGIN_REPEATED")
        self.assertEqual(alert.severity, "HIGH")
        self.assertEqual(alert.timestamp, self.start + timedelta(seconds=4))

        self.process([600, 601, 602, 603, 604])  # A new independent series.
        self.assertEqual(self.count("LOGIN_REPEATED"), 2)

    def test_older_events_imported_after_live_events(self):
        self.process([2, 3, 4, 5, 6])
        self.process([0, 1])  # The import finds the beginning of the same series.
        self.assertEqual(self.count("LOGIN_REPEATED"), 1)

    def test_import_command(self):
        output = LOG_HEADER + "".join(
            log_line(f"2026-12-20 22:00:0{second}.500") for second in (4, 2, 3, 1, 5)
        )
        result = Mock(returncode=0, stdout=output, stderr="")
        with (
            patch.object(login_monitor.subprocess, "run", return_value=result),
            patch.object(login_monitor, "get_system_timezone", return_value=BISHKEK),
        ):
            first, second = StringIO(), StringIO()
            call_command("import_auth_logs", days=7, stdout=first)
            call_command("import_auth_logs", days=7, stdout=second)
        self.assertIn("New events saved: 5", first.getvalue())
        self.assertIn("New events saved: 0", second.getvalue())
        self.assertEqual(self.count("LOGIN_FAILED"), 5)
        self.assertEqual(self.count("LOGIN_REPEATED"), 1)

    def test_log_problems_are_different(self):
        cases = [
            (Mock(returncode=0, stdout=LOG_HEADER, stderr=""), None),
            (Mock(returncode=64, stdout="", stderr="log: some error"), "unavailable"),
            (Mock(returncode=1, stdout="", stderr="Operation not permitted"), "Permission denied"),
            (Mock(returncode=0, stdout="", stderr="log: Cannot run while sandboxed"), "sandboxed"),
        ]
        for result, expected_error in cases:
            with (
                self.subTest(stderr=result.stderr),
                patch.object(login_monitor.subprocess, "run", return_value=result),
            ):
                if expected_error:
                    with self.assertRaisesRegex(login_monitor.LogsUnavailable, expected_error):
                        login_monitor.get_authentication_events(self.start)
                else:
                    events = login_monitor.get_authentication_events(self.start)
                    self.assertEqual(events, [])

    def test_unknown_record_format(self):
        output = LOG_HEADER + log_line("2026-12-20 22:00:01.193") + "new format INCORRECT password"
        status = MonitorStatus()
        with patch.object(login_monitor, "read_system_log", return_value=output):
            with self.assertRaisesRegex(ValueError, "Parsing error"):
                login_monitor.check_failed_logins(status)
        self.assertIsNone(status.last_login_check)  # The interval will be read again.


class ProcessTests(TestCase):
    def test_real_process_start_and_stop(self):
        snapshot = process_monitor.check_processes(None)
        self.assertGreater(len(snapshot), 0)
        self.assertEqual(alert_types(), [])

        process = subprocess.Popen(["/bin/sleep", "30"])
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        snapshot = process_monitor.check_processes(snapshot)
        message = f"(PID {process.pid}"
        started = Alert.objects.get(event_type="PROCESS_STARTED", message__contains=message)
        self.assertEqual(started.source, "sleep")

        process.kill()
        process.wait()
        process_monitor.check_processes(snapshot)
        self.assertTrue(
            Alert.objects.filter(event_type="PROCESS_STOPPED", message__contains=message).exists()
        )

    def check_snapshots(self, previous, current):
        with patch.object(process_monitor, "get_running_processes", return_value=current):
            process_monitor.check_processes(previous)

    def test_watchlist_and_ignored_processes(self):
        WatchlistProcess.objects.create(name="calculator")
        calculator = {"pid": 10, "name": "Calculator", "username": "user"}
        helper = {"pid": 11, "name": "mdworker_shared", "username": "user"}
        self.check_snapshots({}, {(10, 1.0): calculator, (11, 1.0): helper})
        alert = Alert.objects.get()
        self.assertEqual(alert.event_type, "WATCHLIST_PROCESS_STARTED")
        self.assertEqual(alert.severity, "MEDIUM")

    def test_reused_pid(self):
        old = {"pid": 10, "name": "old", "username": "user"}
        new = {"pid": 10, "name": "new", "username": "user"}
        self.check_snapshots({(10, 1.0): old}, {(10, 2.0): new})
        self.assertEqual(alert_types(), ["PROCESS_STARTED", "PROCESS_STOPPED"])

    def test_access_errors(self):
        good = Mock()
        good.as_dict.return_value = {
            "pid": 3, "name": None, "username": None, "status": "running", "create_time": 1.0,
        }
        processes = [good]
        for error in (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            process = Mock()
            process.as_dict.side_effect = error(1)
            processes.insert(0, process)
        with patch.object(psutil, "process_iter", return_value=processes):
            snapshot = process_monitor.get_running_processes()
        self.assertEqual(list(snapshot), [(3, 1.0)])
        self.assertEqual(snapshot[(3, 1.0)]["name"], "unknown")


class MonitorCommandTests(TestCase):
    def setUp(self):
        self.status = MonitorStatus.objects.create(pk=1)

    def test_modules_are_independent(self):
        error = login_monitor.LogsUnavailable("Permission denied: test")
        with patch.object(login_monitor, "read_system_log", side_effect=error):
            processes = run_checks(self.status, None)
        self.status.refresh_from_db()
        self.assertEqual(self.status.file_monitor_status, "ACTIVE")
        self.assertEqual(self.status.login_monitor_status, "UNAVAILABLE")
        self.assertEqual(self.status.process_monitor_status, "ACTIVE")
        self.assertIn("Permission denied", self.status.error_message)
        self.assertEqual(self.status.running_processes, len(processes))
        self.assertTrue(self.status.is_running)

    def test_stop_and_restart(self):
        create_alert("FILE_CREATED", "MEDIUM", "old event", "test")
        with (
            tempfile.TemporaryDirectory() as folder,
            self.settings(BASE_DIR=Path(folder)),
            patch.object(login_monitor, "read_system_log", return_value=LOG_HEADER),
            patch("time.sleep", side_effect=KeyboardInterrupt),
        ):
            for _ in range(2):
                output = StringIO()
                call_command("monitor", stdout=output)
                self.assertIn("stopped", output.getvalue())
        self.status.refresh_from_db()
        self.assertFalse(self.status.is_running)
        self.assertEqual(Alert.objects.filter(message="old event").count(), 1)

    def test_second_monitor_cannot_start(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            self.settings(BASE_DIR=Path(folder)),
            patch("fcntl.flock", side_effect=BlockingIOError),
        ):
            with self.assertRaisesRegex(CommandError, "already running"):
                call_command("monitor", stdout=StringIO())

    def test_old_status_is_inactive(self):
        self.status.file_monitor_status = "ACTIVE"
        self.status.last_check = timezone.now() - timedelta(seconds=21)
        self.assertFalse(self.status.is_running)


class WebTests(TemporaryDirectoryTestCase):
    def setUp(self):
        super().setUp()
        self.admin = User.objects.create_superuser("admin", password="test-password")
        self.client.force_login(self.admin)

    def test_access_is_restricted(self):
        file = self.monitor_file(self.make_file())
        urls = [reverse(name) for name in ("dashboard", "files", "processes", "events")]
        urls += [reverse("file_detail", args=[file.pk]), reverse("events") + "?live=1"]
        normal_user = User.objects.create_user("user", password="test-password")
        for url in urls:
            with self.subTest(url=url):
                self.client.force_login(self.admin)
                self.assertEqual(self.client.get(url).status_code, 200)
                self.client.force_login(normal_user)
                self.assertEqual(self.client.get(url).status_code, 302)
                self.client.logout()
                self.assertEqual(self.client.get(url).status_code, 302)

    def test_login_and_logout(self):
        self.client.logout()
        data = {"username": "admin", "password": "test-password"}
        self.assertRedirects(self.client.post(reverse("login"), data), reverse("dashboard"))
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        self.assertRedirects(self.client.post(reverse("logout")), reverse("login"))

    def test_dashboard_counts_only_today(self):
        create_alert("LOGIN_FAILED", "INFO", "today", "test")
        create_alert("FILE_MODIFIED", "HIGH", "today", "test")
        yesterday = timezone.now() - timedelta(days=1)
        create_alert("LOGIN_FAILED", "INFO", "old", "test", timestamp=yesterday)
        context = self.client.get(reverse("dashboard")).context
        self.assertEqual(context["events_today"], 2)
        self.assertEqual(context["high_today"], 1)
        self.assertEqual(context["failed_logins_today"], 1)

    def test_event_filters(self):
        old = datetime(2026, 1, 10, 23, 30, tzinfo=BISHKEK)
        create_alert("LOGIN_FAILED", "INFO", "login", "test", timestamp=old)
        create_alert("FILE_MODIFIED", "HIGH", "file", "test")
        create_alert("PERMISSION_CHANGED", "MEDIUM", "permission", "test")
        cases = [
            ("", ["permission", "file", "login"]),
            ("?severity=HIGH", ["file"]),
            ("?category=permission", ["permission"]),
            ("?category=authentication&date=2026-01-10", ["login"]),
            ("?date=2026-02-31&category=wrong&page=wrong", ["permission", "file", "login"]),
        ]
        for query, expected in cases:
            with self.subTest(query=query):
                page = self.client.get(reverse("events") + query).context["page"]
                self.assertEqual([alert.message for alert in page], expected)

    def test_live_update_returns_escaped_part_of_page(self):
        create_alert("FILE_CREATED", "MEDIUM", "<script>alert(1)</script>", "test")
        html = self.client.get(reverse("events") + "?live=1").json()["html"]
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<html", html)

    def test_admin_adds_file(self):
        path = self.make_file()
        url = reverse("admin:monitoring_monitoredfile_add")
        self.client.post(url, {"path": str(path), "is_active": "on"})
        file = MonitoredFile.objects.get()
        self.assertEqual(file.original_hash, hashlib.sha256(b"original").hexdigest())
        self.assertEqual(self.client.get(reverse("files")).status_code, 200)

        for bad_path in ("relative.txt", str(self.folder), str(self.folder / "missing"), str(path)):
            with self.subTest(path=bad_path):
                response = self.client.post(url, {"path": bad_path, "is_active": "on"})
                self.assertEqual(response.status_code, 200)  # The form is shown with an error.
        self.assertEqual(MonitoredFile.objects.count(), 1)

        # The baseline cannot be edited through the form.
        change_url = reverse("admin:monitoring_monitoredfile_change", args=[file.pk])
        self.client.post(change_url, {"original_hash": "0" * 64})
        file.refresh_from_db()
        self.assertFalse(file.is_active)
        self.assertNotEqual(file.original_hash, "0" * 64)

    def test_admin_adds_directory_and_watchlist(self):
        self.make_file()
        self.make_file(name="unreadable.txt", permissions=0o000)
        url = reverse("admin:monitoring_monitoreddirectory_add")
        self.client.post(url, {"path": str(self.folder), "is_active": "on"})
        self.assertEqual(MonitoredFile.objects.get().status, "UNCHANGED")
        url = reverse("admin:monitoring_watchlistprocess_add")
        self.client.post(url, {"name": "Calculator", "is_active": "on"})
        self.assertTrue(WatchlistProcess.objects.filter(name="Calculator").exists())

    def test_baseline_update_needs_confirmation(self):
        path = self.make_file()
        file = self.monitor_file(path)
        old_hash = file.original_hash
        path.write_text("changed")
        url = reverse("admin:monitoring_monitoredfile_changelist")
        data = {"action": "update_trusted_baseline", ACTION_CHECKBOX_NAME: [file.pk]}

        self.assertContains(self.client.post(url, data), "Yes, trust the current state")
        file.refresh_from_db()
        self.assertEqual(file.original_hash, old_hash)

        self.client.post(url, {**data, "confirm": "yes"})
        file.refresh_from_db()
        self.assertNotEqual(file.original_hash, old_hash)
        self.assertEqual(alert_types(), ["BASELINE_UPDATED"])

    def test_alerts_are_read_only(self):
        create_alert("FILE_CREATED", "MEDIUM", "event", "test")
        alert = Alert.objects.get()
        for action in ("change", "delete"):
            url = reverse(f"admin:monitoring_alert_{action}", args=[alert.pk])
            self.assertEqual(self.client.post(url, {"message": "x"}).status_code, 403)
        self.assertEqual(Alert.objects.get().message, "event")
