# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate (adjudicates only its own route rule)
@app.route("/login", methods=["POST"])
def login():  # expect-finding: py.user-enumeration covers: Flask
    user = User.query.filter_by(email=request.form["email"]).first()
    if user is None:
        return "No such user", 401
    return "Wrong password", 401


@app.route("/signin", methods=["POST"])
def signin():
    return "Invalid email or password", 401


# Depth phase 5: a Django view is routed by its name (the URL lives in urls.py).
@require_POST
def password_reset(request):  # expect-finding: py.user-enumeration covers: Django
    if not User.objects.filter(email=request.POST["email"]).exists():
        return HttpResponse("No account with that email", status=404)
    return HttpResponse("Check your inbox")


@require_POST
def login_view(request):
    return HttpResponse("Invalid email or password", status=401)


@require_GET
def search_users(request):
    return HttpResponse("User not found", status=404)
