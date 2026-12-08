import shutil
from flask import request


def write_it():
    with open("/srv/out/" + request.args.get("name"), "w") as f:  # expect-finding: py.file-write covers: open
        f.write("x")


def append_it():
    open(request.form["log"], "a").write("line")  # expect-finding: py.file-write


def move_it():
    shutil.move("/tmp/a", request.args.get("to"))  # expect-finding: py.file-write covers: shutil


# Hardened: tainted content, fixed path.
def content_only():
    with open("/srv/out/report.txt", "w") as f:
        f.write(request.args.get("body"))


# Depth phase 3: pathlib writes.
def write_pathlib():
    from pathlib import Path
    Path(request.args.get("name")).write_text("x")  # expect-finding: py.file-write covers: pathlib


def write_pathlib_var():
    import pathlib
    p = pathlib.Path("/srv/out") / request.form["name"]
    p.write_bytes(b"x")  # expect-finding: py.file-write


def append_pathlib():
    from pathlib import Path
    with Path(request.args.get("log")).open("a") as fh:  # expect-finding: py.file-write
        fh.write("line")


# Hardened: fixed path with tainted content, a basename, and a read-mode open.
def write_pathlib_safe():
    import os
    from pathlib import Path
    Path("/srv/out/report.txt").write_text(request.args.get("body"))
    Path("/srv/out", os.path.basename(request.args.get("name"))).write_bytes(b"x")


# Depth phase 3: os.open write flags, os.rename / os.replace destination.
def write_os_open():
    import os
    fd = os.open(request.args.get("name"), os.O_WRONLY | os.O_CREAT)  # expect-finding: py.file-write covers: os
    os.close(fd)


def rename_to():
    import os
    os.rename("/srv/out/tmp.txt", request.form["to"])  # expect-finding: py.file-write covers: os


def replace_to():
    import os
    os.replace("/srv/out/tmp.txt", request.form["to"])  # expect-finding: py.file-write


# Hardened: read-only os.open, a fixed destination (tainted source is not a write target).
def os_safe():
    import os
    fd = os.open("/srv/out/a.txt", os.O_WRONLY | os.O_CREAT)
    os.close(os.open(request.args.get("name"), os.O_RDONLY))
    os.rename("/srv/out/tmp.txt", "/srv/out/final.txt")
    os.rename(os.path.join("/srv/in", os.path.basename(request.form["from"])), "/srv/out/final.txt")
    return fd
