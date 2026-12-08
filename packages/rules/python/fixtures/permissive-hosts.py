ALLOWED_HOSTS = ["*"]  # expect-finding: py.permissive-hosts covers: Django


def configure(settings):
    settings.ALLOWED_HOSTS = ["example.com", "*"]  # expect-finding: py.permissive-hosts


# Hardened.
PROD_ALLOWED_HOSTS = ["example.com"]


# Depth phase 5: Starlette / FastAPI TrustedHostMiddleware.
def add_hosts(app):
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["*"])  # expect-finding: py.permissive-hosts covers: Starlette TrustedHostMiddleware


middleware = [
    Middleware(TrustedHostMiddleware, allowed_hosts=["example.com", '*']),  # expect-finding: py.permissive-hosts covers: Starlette TrustedHostMiddleware
]


def add_hosts_safe(app):
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["example.com", "*.example.com"])
