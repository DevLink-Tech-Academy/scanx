# scanx-fixture-ignore: *.insecure-cookie (cookies here only carry header-injection data)
from flask import request, make_response


def set_it():
    resp = make_response("ok")
    resp.headers["X-Trace"] = request.args.get("t")  # expect-finding: py.header-injection covers: Flask
    return resp


def django_header(request, HttpResponse):
    response = HttpResponse("ok")
    response["X-Trace"] = request.GET.get("t")  # expect-finding: py.header-injection covers: Django
    return response


# Hardened: a plain dict assignment is not a response header (PyGoat broken_auth_lab),
# and neither are an OUTBOUND client session's headers.
def not_a_response(users, session):
    users[request.form.get("u")] = {"password": request.form.get("p")}
    session.headers["X-Trace"] = request.args.get("t")


# Hardened: werkzeug quotes cookie values; constant header.
def cookie():
    resp = make_response("ok")
    resp.set_cookie("lang", request.args.get("lang"))
    return resp

# Depth phase 1: FastAPI / Starlette Response(headers=...) and headers.append.
def starlette_headers():
    from starlette.responses import Response
    return Response("ok", headers={"X-Trace": request.args.get("t")})  # expect-finding: py.header-injection covers: FastAPI / Starlette


def fastapi_json_headers():
    from fastapi.responses import JSONResponse
    return JSONResponse({"ok": True}, headers={"X-Trace": request.args.get("t")})  # expect-finding: py.header-injection covers: FastAPI / Starlette


def starlette_append(response):
    response.headers.append("X-Trace", request.args.get("t"))  # expect-finding: py.header-injection covers: FastAPI / Starlette
    return response


# Hardened: constant headers; an outbound client's headers; a plain list append.
def starlette_safe(response, session, items):
    from starlette.responses import Response
    t = request.args.get("t")
    session.headers.append("X-Trace", t)
    items.append(t)
    response.headers.append("Cache-Control", "no-store")
    return Response("ok", headers={"Cache-Control": "no-store"})
