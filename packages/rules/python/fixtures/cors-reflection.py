from flask import request, make_response


def reflect():
    resp = make_response("ok")
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")  # expect-finding: py.cors-reflection covers: Flask
    return resp


def django_reflect(request, HttpResponse):
    response = HttpResponse("ok")
    response["Access-Control-Allow-Origin"] = request.META.get("HTTP_ORIGIN")  # expect-finding: py.cors-reflection covers: Django
    return response


# Hardened: fixed origin.
def fixed():
    resp = make_response("ok")
    resp.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
    return resp


# FastAPI / Starlette: the Origin reflected through a response's headers= mapping is
# CORS reflection (not header injection).
def starlette_reflect():
    from fastapi.responses import JSONResponse
    origin = request.headers.get("Origin")
    return JSONResponse({"ok": True}, headers={"Access-Control-Allow-Origin": origin})  # expect-finding: py.cors-reflection


# Hardened: fixed origin in the headers= mapping.
def starlette_fixed():
    from fastapi.responses import JSONResponse
    return JSONResponse({"ok": True}, headers={"Access-Control-Allow-Origin": "https://app.example.com"})


# Depth phase 2: a plain Starlette Response(headers=...) reflecting the Origin.
def starlette_response_reflect():
    from starlette.responses import Response
    origin = request.headers.get("Origin")
    return Response("ok", headers={"Access-Control-Allow-Origin": origin})  # expect-finding: py.cors-reflection covers: FastAPI / Starlette


# Hardened: a fixed origin in a plain Response's headers= mapping.
def starlette_response_fixed():
    from starlette.responses import Response
    return Response("ok", headers={"Access-Control-Allow-Origin": "https://app.example.com"})
