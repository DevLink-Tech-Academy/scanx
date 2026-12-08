from authlib.jose import JsonWebToken, jwt


# Depth phase 4: Authlib. jwt.decode checks the signature only; exp / nbf / iss are
# enforced by claims.validate(), so claims used without it are unvalidated.
def claims_unvalidated(token, key):
    claims = jwt.decode(token, key)  # expect-finding: py.jwt-unverified covers: Authlib
    return claims["sub"]


def none_allowed(token, key):
    jwt_none = JsonWebToken(["HS256", "none"])  # expect-finding: py.jwt-unverified covers: Authlib
    return jwt_none.decode(token, key)


# Hardened: claims validated, and a pinned algorithm list.
def claims_validated(token, key):
    claims = jwt.decode(token, key)
    claims.validate()
    return claims["sub"]


def pinned(token, key):
    strict = JsonWebToken(["RS256"])
    claims = strict.decode(token, key)
    claims.validate(leeway=30)
    return claims
