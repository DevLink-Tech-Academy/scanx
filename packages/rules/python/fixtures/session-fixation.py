# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@app.route("/login", methods=["POST"])
def login():  # expect-finding: py.session-fixation covers: Flask
    session["user"] = request.form["user"]
    return 1


@app.route("/signin", methods=["POST"])
def signin():
    session.clear()
    session["user"] = request.form["user"]
    return 1


# Depth phase 5: a Django view is routed by its name (the URL lives in urls.py).
@require_POST
def login_view(request):  # expect-finding: py.session-fixation covers: Django
    request.session["user_id"] = request.POST["user"]
    return 1


@require_POST
def signin_view(request):
    request.session.cycle_key()
    request.session["user_id"] = request.POST["user"]
    return 1


@require_POST
def update_profile(request):
    request.session["theme"] = request.POST["theme"]
    return 1
