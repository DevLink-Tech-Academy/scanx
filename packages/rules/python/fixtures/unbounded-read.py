from flask import request


def upload():
    data = request.get_data()  # expect-finding: py.unbounded-read covers: Flask
    return len(data)


def stream():
    return request.stream.read()  # expect-finding: py.unbounded-read


# Depth phase 5: Django views reading the raw body stream.
def django_upload(request):
    data = request.read()  # expect-finding: py.unbounded-read covers: Django
    return len(data)


def django_upload_bounded(request):
    return len(request.read(65536))


def django_body(request):
    return len(request.body)


# Depth phase 5: Starlette / FastAPI.
async def starlette_upload(request):
    raw = await request.body()  # expect-finding: py.unbounded-read covers: FastAPI / Starlette
    return len(raw)


async def starlette_upload_checked(request):
    if int(request.headers.get("content-length", 0)) > 1_000_000:
        return 413
    raw = await request.body()
    return len(raw)


async def proxy(response):
    return await response.body()


def read_file(fh):
    return fh.read()
