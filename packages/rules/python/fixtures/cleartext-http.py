import requests
import urllib.request


def remote():
    return requests.get("http://api.example.com/v1/items")  # expect-finding: py.cleartext-http covers: requests


def remote_urlopen():
    return urllib.request.urlopen("http://example.com/feed")  # expect-finding: py.cleartext-http covers: urllib


def remote_httpx():
    import httpx
    return httpx.get("http://api.example.com/v1/items")  # expect-finding: py.cleartext-http covers: httpx


# Hardened: TLS, or a loopback dev endpoint.
def remote_tls():
    return requests.get("https://api.example.com/v1/items")


def local():
    return requests.get("http://localhost:8080/health")


# Safe: cloud metadata endpoints and the Android emulator host alias.
def metadata():
    requests.get("http://169.254.169.254/latest/meta-data/")
    requests.get("http://metadata.google.internal/computeMetadata/v1/")
    return requests.get("http://10.0.2.2:8080/api")


# Depth phase 4: aiohttp.
async def remote_aiohttp():
    import aiohttp
    async with aiohttp.ClientSession() as session:
        async with session.get("http://api.example.com/v1/items") as resp:  # expect-finding: py.cleartext-http covers: aiohttp
            return await resp.text()


async def remote_aiohttp_inline():
    import aiohttp
    return await aiohttp.ClientSession().post("http://api.example.com/v1/items")  # expect-finding: py.cleartext-http covers: aiohttp


# Hardened: https, a loopback endpoint, and a get() on a non-aiohttp receiver.
async def remote_aiohttp_tls():
    import aiohttp
    async with aiohttp.ClientSession() as session:
        async with session.get("https://api.example.com/v1/items") as resp:
            return await resp.text()
        async with session.get("http://127.0.0.1:8080/health") as resp:
            return await resp.text()


def defaults(settings):
    return settings.get("http://legacy.example.com/key")
