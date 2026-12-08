# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (route rules see its controllers too; not adjudicated here)
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

WTF_CSRF_ENABLED = False  # expect-finding: py.csrf-disabled covers: Flask-WTF


@csrf_exempt  # expect-finding: py.csrf-disabled covers: Django
def transfer(request):
    amount = request.POST["amount"]
    return amount


@require_POST  # expect-finding: py.csrf-disabled
@csrf_exempt
def delete(request):
    return None


urlpatterns = [csrf_exempt(transfer)]  # expect-finding: py.csrf-disabled covers: Django


# Hardened: protected view.
@require_POST
def update(request):
    return None
