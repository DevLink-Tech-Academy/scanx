SESSION_COOKIE_SECURE = False  # expect-finding: py.insecure-cookie covers: Django settings
SESSION_COOKIE_HTTPONLY = False  # expect-finding: py.insecure-cookie
CSRF_COOKIE_SECURE = False  # expect-finding: py.insecure-cookie


def login(response, token):
    response.set_cookie("sid", token, secure=False)  # expect-finding: py.insecure-cookie covers: set_cookie
    response.set_cookie("sid", token, httponly=False, secure=True)  # expect-finding: py.insecure-cookie


def flask_config(app):
    app.config["SESSION_COOKIE_SECURE"] = False  # expect-finding: py.insecure-cookie covers: Flask config


# Hardened.
SESSION_COOKIE_SAMESITE = "Lax"


def login_safe(response, token):
    response.set_cookie("sid", token, secure=True, httponly=True)


# Plan 12 Task 6: set_cookie without httponly (the default is False).
def prefs(response):
    response.set_cookie("prefs", "dark")  # expect-finding: py.insecure-cookie covers: set_cookie
    response.set_cookie("sid", "v", secure=True)  # expect-finding: py.insecure-cookie
    response.set_cookie("sid2", "v", httponly=True, secure=True)


def logout(response):
    # Deleting a cookie is not a cookie anyone reads.
    response.set_cookie("sid", None)


# Depth phase 4: Starlette / FastAPI SessionMiddleware with https_only=False.
def starlette_session(app):
    from starlette.middleware.sessions import SessionMiddleware
    app.add_middleware(SessionMiddleware, secret_key=load_key(), https_only=False)  # expect-finding: py.insecure-cookie covers: FastAPI / Starlette


def starlette_session_list():
    from starlette.middleware import Middleware
    from starlette.middleware.sessions import SessionMiddleware
    return [Middleware(SessionMiddleware, secret_key=load_key(), https_only=False)]  # expect-finding: py.insecure-cookie covers: FastAPI / Starlette


# Hardened: https_only=True.
def starlette_session_safe(app):
    from starlette.middleware.sessions import SessionMiddleware
    app.add_middleware(SessionMiddleware, secret_key=load_key(), https_only=True)


def load_key():
    import os
    return os.environ["SESSION_KEY"]
