from flask import request
import requests
import urllib.request


def ssrf_vulnerable_requests():
    url = request.args.get("url")
    requests.get(url, timeout=5)  # expect-finding: py.ssrf covers: requests


def ssrf_vulnerable_urlopen():
    url = request.form["url"]
    urllib.request.urlopen(url)  # expect-finding: py.ssrf covers: urllib


# Django source shape (Plan 5 Task 9, PyGoat ground-truthing): request.POST[$X]
# is Django's subscript read API, distinct from Flask's request.form[$X] —
# same taint origin, different framework attribute chain.
def ssrf_vulnerable_django_post():
    url = request.POST["url"]
    requests.get(url)  # expect-finding: py.ssrf


# Hardened: the URL is a fixed literal, so no user-controlled value ever
# reaches the outbound request.
def ssrf_safe():
    requests.get("https://example.com/health")


# Depth phase 2: httpx module functions and client instances.
def ssrf_httpx_get():
    import httpx
    url = request.args.get("url")
    httpx.get(url, timeout=5)  # expect-finding: py.ssrf covers: httpx


def ssrf_httpx_request():
    import httpx
    httpx.request("POST", request.args.get("url"))  # expect-finding: py.ssrf covers: httpx


def ssrf_httpx_client():
    import httpx
    url = request.args.get("url")
    with httpx.Client() as http_client:
        http_client.get(url)  # expect-finding: py.ssrf covers: httpx


async def ssrf_httpx_async_client():
    import httpx
    url = request.args.get("url")
    async with httpx.AsyncClient() as async_client:
        await async_client.post(url, json={})  # expect-finding: py.ssrf covers: httpx


def ssrf_httpx_chained():
    import httpx
    return httpx.Client().get(request.args.get("url"))  # expect-finding: py.ssrf covers: httpx


# Depth phase 2: aiohttp ClientSession.
async def ssrf_aiohttp_session():
    import aiohttp
    url = request.args.get("url")
    async with aiohttp.ClientSession() as http_session:
        async with http_session.get(url) as resp:  # expect-finding: py.ssrf covers: aiohttp
            return await resp.text()


async def ssrf_aiohttp_request():
    import aiohttp
    url = request.args.get("url")
    return await aiohttp.ClientSession().request("GET", url)  # expect-finding: py.ssrf covers: aiohttp


# Depth phase 2: urllib3 PoolManager.
def ssrf_urllib3_pool():
    import urllib3
    url = request.args.get("url")
    pool_manager = urllib3.PoolManager()
    return pool_manager.request("GET", url)  # expect-finding: py.ssrf covers: urllib3


def ssrf_urllib3_chained():
    import urllib3
    return urllib3.PoolManager().request("GET", request.args.get("url"))  # expect-finding: py.ssrf covers: urllib3


# Hardened: constant URLs on the same clients; ordinary receivers of get / request /
# delete (a cache lookup, an ORM session's get / delete) are not outbound requests.
def ssrf_clients_safe(cache, session, forms, User):
    import httpx
    import urllib3
    key = request.args.get("k")
    httpx.get("https://example.com/health")
    with httpx.Client() as http_client:
        http_client.get("https://example.com/health")
    urllib3.PoolManager().request("GET", "https://example.com/health")
    cache.get(key)
    forms.request("GET", key)
    record = session.get(User, key)
    session.delete(record)


# Hardened: Flask's session dict and a SQLAlchemy Session named `session` - their
# get(key) is a lookup, not a request (bare `session` / `http` are not client names).
def ssrf_session_names_safe(engine):
    from flask import session
    from sqlalchemy.orm import Session
    key = request.args.get("k")
    session.get(key)
    with Session(engine) as session:
        session.get(request.args.get("uid"))
