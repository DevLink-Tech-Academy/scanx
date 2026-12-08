import jwt


def claims(token, key):
    return jwt.decode(token, key, algorithms=["HS256"], options={"verify_signature": False})  # expect-finding: py.jwt-unverified covers: PyJWT


def legacy(token):
    return jwt.decode(token, verify=False)  # expect-finding: py.jwt-unverified


def none_alg(token, key):
    return jwt.decode(token, key, algorithms=["none"])  # expect-finding: py.jwt-unverified covers: PyJWT


# Hardened.
def claims_safe(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])
