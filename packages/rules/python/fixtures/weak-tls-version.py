import ssl


def legacy():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect-finding: py.weak-tls-version covers: ssl


def legacy_min(ctx):
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1  # expect-finding: py.weak-tls-version


# Hardened: TLS 1.2+.
def modern(ctx):
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2


# Depth phase 4: pyOpenSSL.
def pyopenssl_tls1():
    from OpenSSL import SSL
    return SSL.Context(SSL.TLSv1_METHOD)  # expect-finding: py.weak-tls-version covers: pyOpenSSL


def pyopenssl_sslv23():
    from OpenSSL import SSL
    ctx = SSL.Context(SSL.SSLv23_METHOD)  # expect-finding: py.weak-tls-version covers: pyOpenSSL
    return ctx


# Hardened: TLS_METHOD / TLSv1_2_METHOD, or SSLv23 with the old versions switched off.
def pyopenssl_modern():
    from OpenSSL import SSL
    return SSL.Context(SSL.TLS_METHOD)


def pyopenssl_tls12():
    from OpenSSL import SSL
    return SSL.Context(SSL.TLSv1_2_METHOD)


def pyopenssl_sslv23_hardened():
    from OpenSSL import SSL
    ctx = SSL.Context(SSL.SSLv23_METHOD)
    ctx.set_options(SSL.OP_NO_SSLv2 | SSL.OP_NO_SSLv3 | SSL.OP_NO_TLSv1 | SSL.OP_NO_TLSv1_1)
    return ctx
