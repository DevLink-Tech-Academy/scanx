import os


def save(p, data):
    if not os.path.exists(p):
        with open(p, "w") as f:  # expect-finding: py.toctou-file covers: os.path
            f.write(data)


# Hardened: exclusive create, no separate check on the same path.
def save_safe(p, data):
    fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.write(fd, data)


# Depth phase 3: pathlib check, then use by path.
def save_pathlib(p, data):
    from pathlib import Path
    if not Path(p).exists():
        Path(p).write_text(data)  # expect-finding: py.toctou-file covers: pathlib


def remove_pathlib(p):
    from pathlib import Path
    path = Path(p)
    if path.exists():
        path.unlink()  # expect-finding: py.toctou-file covers: pathlib


def read_pathlib(p):
    from pathlib import Path
    if Path(p).is_file():
        with Path(p).open() as fh:  # expect-finding: py.toctou-file
            return fh.read()


# Hardened: no check, an exclusive create, a check on a different path, and a
# queryset's exists() (no filesystem).
def save_pathlib_safe(p, q, data, qs):
    from pathlib import Path
    Path(p).write_text(data)
    with Path(p).open("x") as fh:
        fh.write(data)
    if Path(q).exists():
        Path(p).unlink()
    if qs.exists():
        qs.delete()
