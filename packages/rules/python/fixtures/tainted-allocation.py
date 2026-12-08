import os

from flask import request


def pad():
    n = int(request.args.get("n"))
    return "x" * n  # expect-finding: py.tainted-allocation covers: sequence repetition


def rand():
    n = int(request.args.get("n"))
    return os.urandom(n)  # expect-finding: py.tainted-allocation covers: os.urandom


def token():
    import secrets
    n = int(request.args.get("n"))
    return secrets.token_bytes(n)  # expect-finding: py.tainted-allocation covers: secrets


# Hardened: clamped.
def pad_safe():
    n = int(request.args.get("n"))
    return "x" * min(n, 100)


# Depth phase 5: zero-filled buffers sized by the request.
def buffer():
    n = int(request.args.get("n"))
    return bytearray(n)  # expect-finding: py.tainted-allocation covers: bytearray


def buffer_bytes():
    n = int(request.args.get("n"))
    return bytes(n)  # expect-finding: py.tainted-allocation covers: bytearray


def buffer_array():
    import array
    n = int(request.args.get("n"))
    return array.array("b", [0]) * n  # expect-finding: py.tainted-allocation covers: bytearray


# Hardened / not an allocation by size: clamped, or a copy of the payload.
def buffer_safe():
    n = int(request.args.get("n"))
    return bytearray(min(n, 4096))


def copy_body():
    return bytearray(request.data)


def copy_body_counted():
    size = int(request.args.get("n"))
    return bytes(request.data), size


def buffer_inline():
    return bytearray(int(request.args["size"]))  # expect-finding: py.tainted-allocation covers: bytearray
