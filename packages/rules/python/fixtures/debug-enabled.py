DEBUG = True  # expect-finding: py.debug-enabled covers: Django


def main(app):
    app.run(host="0.0.0.0", debug=True)  # expect-finding: py.debug-enabled covers: Flask


# Hardened.
def main_safe(app):
    app.run(host="127.0.0.1", debug=False)


# Depth phase 5: FastAPI / Starlette debug mode.
api = FastAPI(title="shop", debug=True)  # expect-finding: py.debug-enabled covers: FastAPI / Starlette
star = Starlette(debug=True, routes=[])  # expect-finding: py.debug-enabled covers: FastAPI / Starlette
api_safe = FastAPI(title="shop", debug=False)
star_safe = Starlette(routes=[])
