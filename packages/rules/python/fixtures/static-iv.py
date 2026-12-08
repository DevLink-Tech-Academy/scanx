from Crypto.Cipher import AES


def literal_iv(key):
    return AES.new(key, AES.MODE_CBC, b"0000000000000000")  # expect-finding: py.static-iv covers: PyCryptodome


def keyword_iv(key):
    return AES.new(key, AES.MODE_CBC, iv=b"0000000000000000")  # expect-finding: py.static-iv


def cryptography_iv(key):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.CBC(b"0000000000000000"))  # expect-finding: py.static-iv covers: cryptography


def cryptography_iv_safe(key):
    import os
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.CBC(os.urandom(16)))


# Hardened: random IV.
def random_iv(key):
    import os
    return AES.new(key, AES.MODE_CBC, os.urandom(16))
