from celery import shared_task
from django.utils.timezone import now, timedelta
from ip_tracking import models
from ip_tracking.models import RequestLog, SuspiciousIP


@shared_task
def detect_anomalies():
    one_hour_ago = now() - timedelta(hours=1)

    # Too many requests in last hour
    ip_counts = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(count=models.Count("id"))
    )

    for entry in ip_counts:
        if entry["count"] > 100:
            SuspiciousIP.objects.create(
                ip_address=entry["ip_address"],
                reason=f"Excessive requests: {entry['count']} in last hour",
            )

    # Sensitive path access
    sensitive_paths = ["/admin", "/login"]
    logs = RequestLog.objects.filter(timestamp__gte=one_hour_ago, path__in=sensitive_paths)

    for log in logs:
        SuspiciousIP.objects.create(
            ip_address=log.ip_address,
            reason=f"Accessed sensitive path {log.path}",
        )
