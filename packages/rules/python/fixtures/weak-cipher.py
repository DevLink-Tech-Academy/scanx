from Crypto.Cipher import AES, DES, ARC4
from cryptography.hazmat.primitives.ciphers import algorithms, modes


def des(key):
    return DES.new(key, DES.MODE_CBC)  # expect-finding: py.weak-cipher covers: PyCryptodome


def rc4(key):
    return ARC4.new(key)  # expect-finding: py.weak-cipher covers: PyCryptodome


def ecb(key):
    return AES.new(key, AES.MODE_ECB)  # expect-finding: py.weak-cipher covers: PyCryptodome


def hazmat_ecb():
    return modes.ECB()  # expect-finding: py.weak-cipher covers: cryptography


# Hardened: authenticated mode.
def gcm(key):
    return AES.new(key, AES.MODE_GCM)


# Depth phase 4: pyDes (DES / 3DES only).
def pydes_des(key):
    import pyDes
    return pyDes.des(key, pyDes.CBC, b"\0" * 8)  # expect-finding: py.weak-cipher covers: pyDes


def pydes_triple(key):
    import pyDes
    return pyDes.triple_des(key)  # expect-finding: py.weak-cipher covers: pyDes


# Not pyDes: an ordinary des() method on another receiver, and a pyDes helper.
def unit_description(units, x):
    return units.des(x)


def pydes_pad_mode():
    import pyDes
    return pyDes.PAD_PKCS5
