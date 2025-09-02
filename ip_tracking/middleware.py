from django.http import HttpResponseForbidden
from django.utils.timezone import now
from ip_tracking.models import RequestLog, BlockedIP
from  ip_tracking.utils import IpGeoLocation # pyright: ignore[reportMissingImports]
from django.core.cache import cache


class IPTrackingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.geo = IpGeoLocation()

    def __call__(self, request):
        ip = self.get_client_ip(request)

        # Block blacklisted IPs
        if BlockedIP.objects.filter(ip_address=ip).exists():
            return HttpResponseForbidden("Your IP has been blocked.")

        # Check cache for geolocation
        geo_data = cache.get(f"geo_{ip}")
        if not geo_data:
            try:
                geo_info = self.geo.lookup(ip)
                geo_data = {
                    "country": geo_info.get("country_name"),
                    "city": geo_info.get("city"),
                }
                cache.set(f"geo_{ip}", geo_data, 60 * 60 * 24)  # cache 24h
            except Exception:
                geo_data = {"country": None, "city": None}

        # Log request
        RequestLog.objects.create(
            ip_address=ip,
            path=request.path,
            timestamp=now(),
            country=geo_data.get("country"),
            city=geo_data.get("city"),
        )

        return self.get_response(request)

    def get_client_ip(self, request):
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            return x_forwarded_for.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR")
