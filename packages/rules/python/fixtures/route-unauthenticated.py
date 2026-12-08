# scanx-fixture-ignore: *.route-missing-authz, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
@app.route("/admin/users")
def admin_users():  # expect-finding: py.route-unauthenticated covers: Flask
    return 1


@app.get("/admin/stats")
def admin_stats():  # expect-finding: py.route-unauthenticated covers: FastAPI
    return 1


@app.route("/profile")
@login_required
def profile():
    return 1


@app.route("/items")
def items():
    return 1


# Depth phase 5: a Django view is routed by its name (the URL lives in urls.py).
@require_GET
def admin_dashboard(request):  # expect-finding: py.route-unauthenticated covers: Django
    return 1


@require_GET
@login_required
def account_settings(request):
    return 1


class AdminReportView(TemplateView):
    template_name = "report.html"

    def get(self, request):  # expect-finding: py.route-unauthenticated covers: Django
        return 1


class AccountView(LoginRequiredMixin, TemplateView):
    def get(self, request):
        return 1


@method_decorator(login_required, name="dispatch")
class ProfileView(View):
    def get(self, request):
        return 1


# Not a view: an ordinary class and an undecorated helper of the same shapes.
class AdminCache:
    def get(self, key):
        return key


def admin_helper(request):
    return 1
