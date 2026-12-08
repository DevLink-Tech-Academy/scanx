from flask_cors import CORS

CORS_ORIGIN_ALLOW_ALL = True  # expect-finding: py.cors-permissive covers: django-cors-headers
CORS_ALLOW_ALL_ORIGINS = True  # expect-finding: py.cors-permissive


def create(app):
    CORS(app, supports_credentials=True)  # expect-finding: py.cors-permissive covers: Flask-CORS


def handler(response):
    response.headers["Access-Control-Allow-Origin"] = "*"  # expect-finding: py.cors-permissive covers: manual header


# Hardened: explicit origins.
def create_safe(app):
    CORS(app, origins=["https://app.example.com"])


# Depth phase 2: FastAPI / Starlette CORSMiddleware with a wildcard origin AND credentials
# (Starlette then echoes the caller's Origin for cookie-bearing requests).
def fastapi_cors(app):
    from fastapi.middleware.cors import CORSMiddleware
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])  # expect-finding: py.cors-permissive covers: FastAPI / Starlette


def fastapi_cors_reordered(app):
    from fastapi.middleware.cors import CORSMiddleware
    app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=['*'])  # expect-finding: py.cors-permissive covers: FastAPI / Starlette


def starlette_cors_list():
    from starlette.middleware import Middleware
    from starlette.middleware.cors import CORSMiddleware
    return [Middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)]  # expect-finding: py.cors-permissive covers: FastAPI / Starlette


# Hardened: explicit origins with credentials; a wildcard without credentials (a public API).
def fastapi_cors_safe(app):
    from fastapi.middleware.cors import CORSMiddleware
    from starlette.middleware import Middleware
    app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"])
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)
    return [Middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)]
