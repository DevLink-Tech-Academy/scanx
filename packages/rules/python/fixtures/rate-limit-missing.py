# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@app.route("/login", methods=["POST"])
def login():  # expect-finding: py.rate-limit-missing covers: Flask
    return 1


@app.post("/reset-password")
def reset_password():  # expect-finding: py.rate-limit-missing covers: FastAPI
    return 1


@app.route("/forgot", methods=["POST"])
@limiter.limit("5/minute")
def forgot():
    return 1


# Depth phase 5: a Django view is routed by its name (the URL lives in urls.py).
@require_POST
def login_view(request):  # expect-finding: py.rate-limit-missing covers: Django
    return 1


@require_POST
@ratelimit(key="ip", rate="5/m")
def password_reset_view(request):
    return 1


@require_POST
def save_settings(request):
    return 1
