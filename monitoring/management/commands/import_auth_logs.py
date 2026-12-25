from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from monitoring.login_monitor import LogsUnavailable, import_authentication_logs


class Command(BaseCommand):
    help = "Import failed authentication events from the macOS log."

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=7, help="Number of days to read")

    def handle(self, *args, **options):
        days = options["days"]
        self.stdout.write(f"Reading the macOS log for the last {days} day(s). Please wait...")
        try:
            found, new, series = import_authentication_logs(timezone.now() - timedelta(days=days))
        except (LogsUnavailable, ValueError) as error:
            raise CommandError(str(error))

        if found == 0:
            self.stdout.write("No authentication failures found.")
        self.stdout.write(f"Events found: {found}")
        self.stdout.write(f"New events saved: {new}")
        self.stdout.write(f"Series of repeated failures in the database: {series}")
