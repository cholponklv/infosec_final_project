import os

from django import forms
from django.conf import settings
from django.contrib import admin, messages
from django.contrib.admin.helpers import ACTION_CHECKBOX_NAME
from django.template.response import TemplateResponse

from . import file_monitor
from .models import Alert, MonitoredDirectory, MonitoredFile, MonitorStatus, WatchlistProcess

admin.site.site_header = "HIDS Administration"


def get_full_path(path):
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        raise forms.ValidationError("Enter an absolute path or a path that starts with ~.")
    return os.path.realpath(path)  # /etc/hosts becomes /private/etc/hosts


class MonitoredFileForm(forms.ModelForm):
    def clean_path(self):
        path = get_full_path(self.cleaned_data["path"])
        try:
            file_monitor.get_file_stat(path)
            file_monitor.calculate_hash(path)
        except OSError as error:
            raise forms.ValidationError(f"This file cannot be monitored: {error}")
        return path


class MonitoredDirectoryForm(forms.ModelForm):
    def clean_path(self):
        path = get_full_path(self.cleaned_data["path"])
        try:
            files = file_monitor.list_files(path)
        except OSError as error:
            raise forms.ValidationError(f"This directory cannot be monitored: {error}")
        # A very large directory would make every check too slow.
        if len(files) > settings.MAX_DIRECTORY_FILES:
            raise forms.ValidationError("This directory has too many files.")
        return path


@admin.register(MonitoredFile)
class MonitoredFileAdmin(admin.ModelAdmin):
    form = MonitoredFileForm
    list_display = ["path", "status", "current_permissions", "is_active", "last_checked"]
    list_filter = ["status", "is_active"]
    search_fields = ["path"]
    actions = ["update_trusted_baseline"]

    def get_fields(self, request, obj=None):
        if obj is None:
            return ["path", "is_active"]
        return [field.name for field in MonitoredFile._meta.fields]

    def get_readonly_fields(self, request, obj=None):
        if obj is None:
            return []
        return [name for name in self.get_fields(request, obj) if name != "is_active"]

    def save_model(self, request, obj, form, change):
        if change:
            # Save only this field: the monitor may be updating the others right now.
            obj.save(update_fields=["is_active"])
        else:
            file_monitor.create_baseline(obj)

    @admin.action(description="Update trusted baseline", permissions=["change"])
    def update_trusted_baseline(self, request, queryset):
        if "confirm" not in request.POST:
            context = {
                **self.admin_site.each_context(request),
                "title": "Update trusted baseline",
                "files": queryset,
                "checkbox_name": ACTION_CHECKBOX_NAME,
            }
            return TemplateResponse(request, "admin/confirm_baseline.html", context)

        for file in queryset:
            try:
                file_monitor.update_baseline(file, request.user.get_username())
                self.message_user(request, f"Baseline updated: {file.path}")
            except OSError as error:
                text = f"Baseline was not updated: {file.path} ({error.strerror or error})"
                self.message_user(request, text, messages.ERROR)


@admin.register(MonitoredDirectory)
class MonitoredDirectoryAdmin(admin.ModelAdmin):
    form = MonitoredDirectoryForm
    list_display = ["path", "is_active", "created_at"]
    list_filter = ["is_active"]
    search_fields = ["path"]

    def get_readonly_fields(self, request, obj=None):
        return ["path"] if obj else []

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if not change:
            file_monitor.create_directory_baseline(obj)


@admin.register(WatchlistProcess)
class WatchlistProcessAdmin(admin.ModelAdmin):
    list_display = ["name", "description", "is_active"]
    list_filter = ["is_active"]
    search_fields = ["name"]


class ReadOnlyAdmin(admin.ModelAdmin):
    """Data created by the monitor can be viewed but not changed."""

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Alert)
class AlertAdmin(ReadOnlyAdmin):
    list_display = ["timestamp", "severity", "event_type", "source", "message"]
    list_filter = ["severity", "event_type", "timestamp"]
    search_fields = ["source", "message"]


@admin.register(MonitorStatus)
class MonitorStatusAdmin(ReadOnlyAdmin):
    list_display = [
        "last_check", "file_monitor_status", "login_monitor_status", "process_monitor_status",
    ]
