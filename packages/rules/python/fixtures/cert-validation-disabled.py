import ssl
import requests


def fetch(url):
    return requests.get(url, verify=False)  # expect-finding: py.cert-validation-disabled covers: requests


def post(url, body):
    return requests.post(url, data=body, timeout=5, verify=False)  # expect-finding: py.cert-validation-disabled


def unverified():
    return ssl._create_unverified_context()  # expect-finding: py.cert-validation-disabled covers: ssl


def no_hostname(ctx):
    ctx.check_hostname = False  # expect-finding: py.cert-validation-disabled
    ctx.verify_mode = ssl.CERT_NONE  # expect-finding: py.cert-validation-disabled covers: ssl


def fetch_httpx(url):
    import httpx
    return httpx.Client(verify=False).get(url)  # expect-finding: py.cert-validation-disabled covers: httpx


# Hardened: verification on (the default), or a pinned CA bundle.
def fetch_safe(url):
    return requests.get(url, verify="/etc/ssl/certs/ca.pem")


# Depth phase 4: urllib3.
def pool_no_verify():
    import urllib3
    return urllib3.PoolManager(cert_reqs="CERT_NONE")  # expect-finding: py.cert-validation-disabled covers: urllib3


def pool_no_verify_ssl_const():
    from urllib3 import HTTPSConnectionPool
    return HTTPSConnectionPool("example.com", cert_reqs=ssl.CERT_NONE)  # expect-finding: py.cert-validation-disabled covers: urllib3


def pool_verify():
    import urllib3
    return urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs="/etc/ssl/certs/ca.pem")


# Depth phase 4: aiohttp.
async def aio_no_verify(url):
    import aiohttp
    async with aiohttp.ClientSession() as session:
        async with session.get(url, ssl=False) as resp:  # expect-finding: py.cert-validation-disabled covers: aiohttp
            return await resp.text()


def aio_connector():
    import aiohttp
    return aiohttp.TCPConnector(verify_ssl=False)  # expect-finding: py.cert-validation-disabled covers: aiohttp


def aio_connector_ssl_off():
    from aiohttp import TCPConnector
    return TCPConnector(ssl=False)  # expect-finding: py.cert-validation-disabled covers: aiohttp


async def aio_inline_no_verify(url):
    import aiohttp
    return await aiohttp.ClientSession().get(url, ssl=False)  # expect-finding: py.cert-validation-disabled


# Safe: an unrelated client's ssl=False (a cache / broker option) in an aiohttp file.
async def cache_lookup(cache):
    return await cache.get("key", ssl=False)


async def aio_verify(url, ctx):
    import aiohttp
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ctx)) as session:
        async with session.get(url, ssl=ctx) as resp:
            return await resp.text()
