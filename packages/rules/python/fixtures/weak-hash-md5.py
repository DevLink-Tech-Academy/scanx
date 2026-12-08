import hashlib


def weak_hash_md5_ctor_arg():
    hashlib.md5(b"data")  # expect-finding: py.weak-hash-md5 covers: hashlib


def weak_hash_md5_ctor_bare():
    h = hashlib.md5()  # expect-finding: py.weak-hash-md5
    h.update(b"data")


def strong_hash_sha256():
    hashlib.sha256(b"data")


# Depth phase 4: PyCryptodome and cryptography (hazmat).
def weak_hash_md5_pycryptodome(data):
    from Crypto.Hash import MD5
    return MD5.new(data).hexdigest()  # expect-finding: py.weak-hash-md5 covers: PyCryptodome


def weak_hash_md5_pycryptodome_qualified(data):
    import Crypto.Hash.MD5
    return Crypto.Hash.MD5.new(data).hexdigest()  # expect-finding: py.weak-hash-md5


def weak_hash_md5_hazmat(data):
    from cryptography.hazmat.primitives import hashes
    h = hashes.Hash(hashes.MD5())  # expect-finding: py.weak-hash-md5 covers: cryptography
    h.update(data)
    return h.finalize()


# Hardened: the same APIs with SHA-256.
def strong_hash_pycryptodome(data):
    from Crypto.Hash import SHA256
    return SHA256.new(data).hexdigest()


def strong_hash_hazmat(data):
    from cryptography.hazmat.primitives import hashes
    h = hashes.Hash(hashes.SHA256())
    h.update(data)
    return h.finalize()


def unrelated_new(registry, name):
    return registry.new(name)
