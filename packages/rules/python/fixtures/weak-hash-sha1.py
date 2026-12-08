import hashlib


def weak_hash_sha1_ctor_arg():
    hashlib.sha1(b"data")  # expect-finding: py.weak-hash-sha1 covers: hashlib


def weak_hash_sha1_ctor_bare():
    h = hashlib.sha1()  # expect-finding: py.weak-hash-sha1
    h.update(b"data")


def strong_hash_sha256():
    hashlib.sha256(b"data")


# Depth phase 4: PyCryptodome and cryptography (hazmat).
def weak_hash_sha1_pycryptodome(data):
    from Crypto.Hash import SHA1
    return SHA1.new(data).hexdigest()  # expect-finding: py.weak-hash-sha1 covers: PyCryptodome


def weak_hash_sha1_pycryptodome_qualified(data):
    import Cryptodome.Hash.SHA1
    return Cryptodome.Hash.SHA1.new(data).hexdigest()  # expect-finding: py.weak-hash-sha1


def weak_hash_sha1_hazmat(data):
    from cryptography.hazmat.primitives import hashes
    h = hashes.Hash(hashes.SHA1())  # expect-finding: py.weak-hash-sha1 covers: cryptography
    h.update(data)
    return h.finalize()


# Hardened: the same APIs with SHA-256 / SHA-512.
def strong_hash_pycryptodome(data):
    from Crypto.Hash import SHA256
    return SHA256.new(data).hexdigest()


def strong_hash_hazmat(data):
    from cryptography.hazmat.primitives import hashes
    h = hashes.Hash(hashes.SHA512())
    h.update(data)
    return h.finalize()
