from flask import request, redirect
from django.http import HttpResponseRedirect


def flask_next():
    return redirect(request.args.get("next"))  # expect-finding: py.open-redirect covers: Flask


def django_next(request):
    return HttpResponseRedirect(request.GET.get("next"))  # expect-finding: py.open-redirect covers: Django


# Hardened: constant target.
def home():
    return redirect("/home")


# Depth phase 2: FastAPI / Starlette RedirectResponse.
def starlette_next():
    from fastapi.responses import RedirectResponse
    return RedirectResponse(request.args.get("next"))  # expect-finding: py.open-redirect covers: FastAPI / Starlette


def starlette_next_kw():
    from starlette.responses import RedirectResponse
    return RedirectResponse(url=request.args.get("next"), status_code=303)  # expect-finding: py.open-redirect covers: FastAPI / Starlette


# Hardened: constant targets.
def starlette_home():
    from fastapi.responses import RedirectResponse
    RedirectResponse(url="/login", status_code=303)
    return RedirectResponse("/home")
