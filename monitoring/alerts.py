import logging

from django.utils import timezone

from .models import Alert

logger = logging.getLogger(__name__)


def create_alert(event_type, severity, message, source, timestamp=None, event_id=None):
    """Save one security event and print it in the terminal."""
    timestamp = timestamp or timezone.now()
    Alert.objects.create(
        event_type=event_type,
        severity=severity,
        message=message,
        source=source,
        timestamp=timestamp,
        event_id=event_id,
    )
    local_time = timezone.localtime(timestamp).strftime("%Y-%m-%d %H:%M:%S")
    logger.info("%s [%s] %s", local_time, severity, message)
