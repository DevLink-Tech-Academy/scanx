import os
import zipfile


def unzip(archive, dest):
    z = zipfile.ZipFile(archive)
    for name in z.namelist():
        target = os.path.join(dest, name)  # expect-finding: py.zip-slip covers: zipfile
        with open(target, "wb") as fh:  # expect-finding: py.zip-slip
            fh.write(z.read(name))


def untar(archive, dest):
    import tarfile
    t = tarfile.open(archive)
    for member in t.getmembers():
        target = os.path.join(dest, member.name)  # expect-finding: py.zip-slip covers: tarfile
        t.extract(member, target)


# Hardened: containment check.
def unzip_safe(archive, dest):
    z = zipfile.ZipFile(archive)
    for name in z.namelist():
        target = os.path.realpath(os.path.join(dest, name))
        if os.path.commonpath([target, os.path.realpath(dest)]) != os.path.realpath(dest):
            raise ValueError("bad entry")


# Depth phase 3: tarfile.extractall with no extraction filter.
def untar_all(archive, dest):
    import tarfile
    t = tarfile.open(archive)
    t.extractall(dest)  # expect-finding: py.zip-slip covers: extractall


def untar_all_with(archive, dest):
    import tarfile
    with tarfile.open(archive, "r:gz") as tar:  # expect-finding: py.zip-slip covers: extractall
        tar.extractall(path=dest)


def untar_all_trusted(archive, dest):
    import tarfile
    with tarfile.open(archive) as tar:  # expect-finding: py.zip-slip
        tar.extractall(dest, filter="fully_trusted")


def untar_inline(archive, dest):
    import tarfile
    tarfile.open(archive).extractall(dest)  # expect-finding: py.zip-slip


# Hardened: the data filter; zipfile.extractall (sanitises '..' and absolute names itself).
def untar_all_safe(archive, dest):
    import tarfile
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")
    zipfile.ZipFile(archive).extractall(dest)
    z = zipfile.ZipFile(archive)
    z.extractall(dest)
