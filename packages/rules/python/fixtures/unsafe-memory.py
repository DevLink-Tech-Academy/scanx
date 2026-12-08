import ctypes


def copy(request, dst, src):
    ctypes.memmove(dst, src, int(request.args["n"]))  # expect-finding: py.unsafe-memory covers: ctypes


# Hardened: a constant size.
def copy_safe(dst, src):
    ctypes.memmove(dst, src, 16)
