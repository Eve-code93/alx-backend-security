from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from ratelimit.decorators import ratelimit # type: ignore

@csrf_exempt
@ratelimit(key="ip", rate="10/m", block=True)
def login_view_authenticated(request):
    return HttpResponse("Authenticated login attempt")


@csrf_exempt
@ratelimit(key="ip", rate="5/m", block=True)
def login_view_anonymous(request):
    return HttpResponse("Anonymous login attempt")
