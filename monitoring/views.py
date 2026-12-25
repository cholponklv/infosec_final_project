from django.contrib.auth.decorators import user_passes_test
from django.core.paginator import Paginator
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render
from django.template.loader import render_to_string
from django.utils import timezone
from django.utils.dateparse import parse_date

from .file_monitor import get_active_files
from .models import Alert, MonitoredFile, MonitorStatus
from .process_monitor import get_running_processes, get_watchlist

EVENT_CATEGORIES = {
    "file": [
        "FILE_MODIFIED", "FILE_DELETED", "FILE_CREATED", "FILE_RESTORED",
        "FILE_UNAVAILABLE", "BASELINE_UPDATED",
    ],
    "permission": ["PERMISSION_CHANGED", "PERMISSION_RESTORED", "OWNER_CHANGED", "GROUP_CHANGED"],
    "authentication": ["LOGIN_FAILED", "LOGIN_REPEATED"],
    "process": ["PROCESS_STARTED", "PROCESS_STOPPED", "WATCHLIST_PROCESS_STARTED"],
}

admin_required = user_passes_test(lambda user: user.is_superuser)


def render_page(request, template, context):
    """Return the full page, or only its live part when script.js asks for it."""
    if "live" in request.GET:
        html = render_to_string(f"{template}#live", context, request)
        return JsonResponse({"html": html})
    return render(request, template, context)


@admin_required
def dashboard(request):
    midnight = timezone.localtime().replace(hour=0, minute=0, second=0, microsecond=0)
    today = Alert.objects.filter(timestamp__gte=midnight)
    # Before the first start of the monitor there is no saved status.
    status = MonitorStatus.objects.first() or MonitorStatus()
    context = {
        "status": status,
        "modules": [
            ("File Integrity Monitor", status.file_monitor_status),
            ("Authentication Monitor", status.login_monitor_status),
            ("Process Monitor", status.process_monitor_status),
        ],
        "events_today": today.count(),
        "high_today": today.filter(severity="HIGH").count(),
        "failed_logins_today": today.filter(event_type="LOGIN_FAILED").count(),
        "alerts": Alert.objects.all()[:10],
    }
    return render_page(request, "dashboard.html", context)


@admin_required
def files(request):
    context = {"files": get_active_files()}
    return render_page(request, "files.html", context)


@admin_required
def file_detail(request, pk):
    file = get_object_or_404(MonitoredFile, pk=pk)
    context = {"file": file, "alerts": Alert.objects.filter(source=file.path)[:20]}
    return render_page(request, "file_detail.html", context)


@admin_required
def processes(request):
    search = request.GET.get("q", "").strip()
    watchlist = get_watchlist()
    process_list = []
    for process in get_running_processes().values():
        if search.lower() in process["name"].lower():
            process["on_watchlist"] = process["name"].lower() in watchlist
            process_list.append(process)
    # Watchlisted processes first, then by name.
    process_list.sort(key=lambda p: (not p["on_watchlist"], p["name"].lower(), p["pid"]))
    return render_page(request, "processes.html", {"processes": process_list, "search": search})


@admin_required
def events(request):
    severity = request.GET.get("severity", "")
    category = request.GET.get("category", "")
    date_text = request.GET.get("date", "")

    alerts = Alert.objects.all()
    if severity:
        alerts = alerts.filter(severity=severity)
    if category in EVENT_CATEGORIES:
        alerts = alerts.filter(event_type__in=EVENT_CATEGORIES[category])
    try:
        date = parse_date(date_text)
    except ValueError:  # For example: 2026-02-31
        date = None
    if date:
        alerts = alerts.filter(timestamp__date=date)

    context = {
        "page": Paginator(alerts, 25).get_page(request.GET.get("page")),
        "severity": severity,
        "category": category,
        "date": date_text if date else "",
        "severities": Alert.SEVERITIES,
        "categories": EVENT_CATEGORIES,
    }
    return render_page(request, "events.html", context)
