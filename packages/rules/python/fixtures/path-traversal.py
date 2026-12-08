import os
from flask import request, send_file


def read_it():
    name = request.args.get("f")
    return open("/srv/data/" + name).read()  # expect-finding: py.path-traversal covers: open


def read_binary():
    return open(request.args.get("p"), "rb").read()  # expect-finding: py.path-traversal


def serve_it():
    return send_file(request.args.get("p"))  # expect-finding: py.path-traversal covers: Flask send_file


def delete_it():
    os.remove(os.path.join("/srv/data", request.form["name"]))  # expect-finding: py.path-traversal covers: os / shutil


# Hardened: basename strips directories.
def safe_read():
    name = os.path.basename(request.args.get("f"))
    return open(os.path.join("/srv/data", name)).read()


# Hardened: a join that never touches the filesystem.
def url_join():
    return os.path.join("/api", request.args.get("section"))


# Depth phase 3: pathlib reads / deletes.
def read_pathlib():
    from pathlib import Path
    return Path(request.args.get("f")).read_text()  # expect-finding: py.path-traversal covers: pathlib


def read_pathlib_var():
    import pathlib
    p = pathlib.Path("/srv/data") / request.args.get("f")
    return p.read_bytes()  # expect-finding: py.path-traversal


def open_pathlib():
    from pathlib import Path
    with Path(request.args.get("f")).open() as fh:  # expect-finding: py.path-traversal
        return fh.read()


def delete_pathlib():
    from pathlib import Path
    Path(request.form["name"]).unlink()  # expect-finding: py.path-traversal


# Hardened: basename, a constant path, and a write-mode open (py.file-write's).
def read_pathlib_safe():
    from pathlib import Path
    name = os.path.basename(request.args.get("f"))
    Path("/srv/data/static.txt").unlink()
    return (Path("/srv/data") / name).read_text() + Path("/srv/data/index.txt").read_text()


def open_pathlib_write():
    from pathlib import Path
    with Path("/srv/out/" + request.args.get("name")).open("w") as fh:  # expect-finding: py.file-write
        fh.write("x")


# Depth phase 3: Django FileResponse / static.serve.
def django_download(request):
    from django.http import FileResponse
    path = request.GET.get("f")
    return FileResponse(open(path, "rb"))  # expect-finding: py.path-traversal covers: Django FileResponse


def django_serve(request):
    from django.views import static
    return static.serve(request, request.GET.get("f"), document_root="/srv/media")  # expect-finding: py.path-traversal covers: Django FileResponse


# Hardened: a constant file, a basename, and an in-memory buffer of request bytes.
def django_download_safe(request):
    import io
    from django.http import FileResponse
    from django.views import static
    static.serve(request, os.path.basename(request.GET.get("f")), document_root="/srv/media")
    FileResponse(io.BytesIO(request.body), filename="echo.bin")
    return FileResponse(open("/srv/media/logo.png", "rb"))


# Depth phase 3: FastAPI / Starlette FileResponse(path).
from fastapi import FastAPI
from fastapi.responses import FileResponse

app = FastAPI()


@app.get("/files/{name}")
def fastapi_download(name: str):
    return FileResponse(os.path.join("/srv/files", name))  # expect-finding: py.path-traversal covers: FastAPI / Starlette


@app.get("/files-safe/{name}")
def fastapi_download_safe(name: str):
    return FileResponse(os.path.join("/srv/files", os.path.basename(name)))


def starlette_download():
    from starlette.responses import FileResponse
    return FileResponse(path=request.args.get("p"))  # expect-finding: py.path-traversal covers: FastAPI / Starlette


# Hardened: the resolved path is checked against the base directory before the read
# (OWASP Benchmark Python pathtraver shape).
def contained_read():
    from pathlib import Path
    base = Path("/srv/data")
    p = (base / request.args.get("f")).resolve()
    if not str(p).startswith(str(base)):
        return "Invalid Path."
    return p.read_text()


# Hardened: the same containment check through Path.is_relative_to.
def contained_read_relative():
    from pathlib import Path
    base = Path("/srv/data")
    p = (base / request.args.get("f")).resolve()
    if not p.is_relative_to(base):
        return "Invalid Path."
    return p.read_text()


# Fix pass: a prefix check on an UNRESOLVED path ("../" still escapes it) is not
# a containment guard.
BASE = "/srv/files"


def prefix_check_unresolved():
    name = request.args.get("name")
    p = os.path.join(BASE, name)
    if not str(p).startswith(BASE):
        return "Invalid Path."
    return open(p).read()  # expect-finding: py.path-traversal


def prefix_check_on_other_value():
    name = request.args.get("name")
    if str(name).startswith("x"):
        pass
    return open(name).read()  # expect-finding: py.path-traversal


def pathlib_prefix_unresolved():
    from pathlib import Path
    base = Path("/srv/data")
    p = base / request.args.get("f")
    if not str(p).startswith(str(base)):
        return "Invalid Path."
    return p.read_text()  # expect-finding: py.path-traversal


# Fix pass: unlink() is a path sink only on a path object built from the data
# (an ORM record's unlink() deletes a row, not a file).
def delete_record():
    rid = request.args.get("id")
    rec = env["res.partner"].browse(int(rid))
    rec.unlink()
    return "ok"


def delete_under_base():
    from pathlib import Path
    (Path("/srv/tmp") / request.args.get("f")).unlink()  # expect-finding: py.path-traversal
