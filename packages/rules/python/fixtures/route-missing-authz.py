# scanx-fixture-ignore: *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@app.route("/transfer", methods=["POST"])
def transfer():  # expect-finding: py.route-missing-authz covers: Flask
    return 1


@app.delete("/orders/{order_id}")
def cancel_order(order_id):  # expect-finding: py.route-missing-authz covers: FastAPI
    return order_id


@require_POST
def django_transfer(request):  # expect-finding: py.route-missing-authz covers: Django
    return 1


@app.route("/account/delete", methods=["POST"])
@login_required
def delete_account():
    return 1


@app.post("/items")
def create(item, user=Depends(get_current_user)):
    return item


@app.route("/login", methods=["POST"])
def login():
    return 1
