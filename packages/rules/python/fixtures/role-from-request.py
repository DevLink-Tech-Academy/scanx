def promote(request, user):
    user.is_admin = request.POST["is_admin"]  # expect-finding: py.role-from-request covers: model attribute
    user.role = request.args.get("role")  # expect-finding: py.role-from-request


def create(request, User):
    return User.objects.create(name=request.POST["name"], is_staff=request.POST["staff"])  # expect-finding: py.role-from-request covers: Django ORM


# Hardened.
def promote_safe(request, user):
    user.role = "member"
    user.nickname = request.POST["nickname"]


def render(request, render_template):
    return render_template("dash.html", role=request.args["role"])  # a template variable, not a privilege
