import os
import tempfile


def scratch():
    return tempfile.mktemp(suffix=".csv")  # expect-finding: py.insecure-tempfile covers: tempfile


def legacy():
    return os.tempnam("/tmp", "rep")  # expect-finding: py.insecure-tempfile covers: os.tempnam / os.tmpnam


# Hardened: mkstemp / NamedTemporaryFile create the file atomically.
def scratch_safe():
    return tempfile.mkstemp(suffix=".csv")
