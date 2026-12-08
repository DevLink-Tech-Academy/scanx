import hmac
from Crypto.Cipher import AES
from cryptography.fernet import Fernet


def aes():
    return AES.new(b"0123456789abcdef", AES.MODE_GCM)  # expect-finding: py.hardcoded-crypto-key covers: PyCryptodome


def fernet():
    return Fernet(b"ZmFrZS1rZXktZm9yLXRlc3RpbmctcHVycG9zZXMtMDA=")  # expect-finding: py.hardcoded-crypto-key covers: cryptography Fernet


def mac(msg):
    return hmac.new(b"secret-key", msg, "sha256")  # expect-finding: py.hardcoded-crypto-key covers: hmac


def sign(payload):
    import jwt
    return jwt.encode(payload, "hard-coded-signing-key", algorithm="HS256")  # expect-finding: py.hardcoded-crypto-key covers: PyJWT


# Hardened: key from the environment.
def aes_env():
    import os
    return AES.new(os.environ["APP_KEY"].encode(), AES.MODE_GCM)
