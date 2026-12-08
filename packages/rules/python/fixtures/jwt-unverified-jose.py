from jose import jwt


def claims(token, key):
    return jwt.decode(token, key, algorithms=["HS256"], options={"verify_signature": False})  # expect-finding: py.jwt-unverified covers: python-jose


# Hardened.
def claims_safe(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])
