# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration (adjudicates only its own route rule)
@app.route("/invoices/<int:pk>")
@login_required
def invoice(pk):  # expect-finding: py.idor-candidate covers: Flask-SQLAlchemy
    return Invoice.query.get_or_404(pk)


@app.route("/mine/<int:pk>")
@login_required
def mine(pk):
    inv = Invoice.query.get_or_404(pk)
    if inv.owner_id != current_user.id:
        abort(403)
    return inv


# Plan 12 Task 8: write-by-id.
@app.route("/invoices/<int:pk>", methods=["DELETE"])
@login_required
def delete_invoice(pk):  # expect-finding: py.idor-candidate covers: Django ORM
    Invoice.objects.filter(pk=pk).delete()
    return "", 204


@app.route("/mine/<int:pk>", methods=["DELETE"])
@login_required
def delete_mine(pk):
    Invoice.objects.filter(pk=pk, owner=request.user).delete()
    return "", 204


# Depth phase 5: SQLAlchemy session lookups by a client-supplied id.
@app.get("/orders/{order_id}")
def get_order(order_id: str):  # expect-finding: py.idor-candidate covers: SQLAlchemy
    return session.get(Order, order_id)


@app.route("/carts/<cart_id>")
def get_cart(cart_id):  # expect-finding: py.idor-candidate covers: SQLAlchemy
    return db.session.query(Cart).get(cart_id)


@app.route("/my-orders/<order_id>")
def my_order(order_id):
    order = db.session.get(Order, order_id)
    if order.owner_id != current_user.id:
        abort(403)
    return order


@app.route("/prefs/<key>")
def prefs(key):
    return session.get("theme", key)


@app.route("/proxy/<item>")
def proxy(item):
    return session.get(API_URL, item)
