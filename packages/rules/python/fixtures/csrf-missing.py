# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@app.route("/transfer", methods=["POST"])
def transfer():  # expect-finding: py.csrf-missing covers: Flask
    return 1


@app.route("/settings", methods=["POST"])
@csrf.protect
def settings():
    return 1


@require_POST
def django_view(request):
    return 1
