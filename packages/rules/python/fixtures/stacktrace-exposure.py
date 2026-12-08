import traceback
from flask import jsonify, make_response


def handler():
    try:
        risky()
    except Exception:
        return jsonify({"error": traceback.format_exc()})  # expect-finding: py.stacktrace-exposure covers: Flask


def django_handler(request, HttpResponse):
    try:
        risky()
    except Exception:
        return HttpResponse(traceback.format_exc(), status=500)  # expect-finding: py.stacktrace-exposure covers: Django


# Hardened: generic message; the trace goes to the log.
def handler_safe(logger):
    try:
        risky()
    except Exception:
        logger.error(traceback.format_exc())
        return jsonify({"error": "internal error"})


# Depth phase 2: FastAPI JSONResponse / HTTPException detail carrying the trace.
def fastapi_handler():
    from fastapi.responses import JSONResponse
    try:
        risky()
    except Exception:
        return JSONResponse({"error": traceback.format_exc()}, status_code=500)  # expect-finding: py.stacktrace-exposure covers: FastAPI


def fastapi_handler_content_kw():
    from fastapi.responses import JSONResponse
    try:
        risky()
    except Exception:
        return JSONResponse(status_code=500, content={"trace": traceback.format_exc()})  # expect-finding: py.stacktrace-exposure covers: FastAPI


def fastapi_http_exception():
    from fastapi import HTTPException
    try:
        risky()
    except Exception:
        raise HTTPException(status_code=500, detail=traceback.format_exc())  # expect-finding: py.stacktrace-exposure covers: FastAPI


# Hardened: the trace is logged; the client gets a generic message.
def fastapi_handler_safe(logger):
    from fastapi import HTTPException
    from fastapi.responses import JSONResponse
    try:
        risky()
    except ValueError:
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=400, detail="bad request")
    except Exception:
        logger.error(traceback.format_exc())
        return JSONResponse(status_code=500, content={"error": "internal error"})
