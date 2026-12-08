from flask import request

# Shared source set (Plan 7 Task 2): each source feeds the same sql sink.


def from_args_index(cur):
    cur.execute("SELECT * FROM t WHERE a = '" + request.args["a"] + "'")  # expect-finding: py.sql-injection


def from_form_get(cur):
    cur.execute("SELECT * FROM t WHERE f = '" + request.form.get("f") + "'")  # expect-finding: py.sql-injection


def from_values(cur):
    cur.execute("SELECT * FROM t WHERE v = '" + request.values.get("v") + "'")  # expect-finding: py.sql-injection


def from_json(cur):
    data = request.get_json()
    cur.execute("SELECT * FROM t WHERE j = '" + data["j"] + "'")  # expect-finding: py.sql-injection


def from_json_attr(cur):
    data = request.json
    cur.execute("SELECT * FROM t WHERE j = '" + data["j"] + "'")  # expect-finding: py.sql-injection


def from_cookie(cur):
    cur.execute("SELECT * FROM t WHERE c = '" + request.cookies.get("c") + "'")  # expect-finding: py.sql-injection


def from_header(cur):
    cur.execute("SELECT * FROM t WHERE h = '" + request.headers.get("X-Tenant") + "'")  # expect-finding: py.sql-injection


def from_django_get(cur, request):
    cur.execute("SELECT * FROM t WHERE g = '" + request.GET.get("g") + "'")  # expect-finding: py.sql-injection


def from_django_get_index(cur, request):
    cur.execute("SELECT * FROM t WHERE g = '" + request.GET["g"] + "'")  # expect-finding: py.sql-injection


def from_django_post_get(cur, request):
    cur.execute("SELECT * FROM t WHERE p = '" + request.POST.get("p") + "'")  # expect-finding: py.sql-injection


def from_django_post_index(cur, request):
    cur.execute("SELECT * FROM t WHERE p = '" + request.POST["p"] + "'")  # expect-finding: py.sql-injection


def from_raw_body(cur, request):
    cur.execute("SELECT * FROM t WHERE b = '" + request.body + "'")  # expect-finding: py.sql-injection


def from_data(cur):
    cur.execute("SELECT * FROM t WHERE d = '" + request.data + "'")  # expect-finding: py.sql-injection


# Hardened: parameterized query.
def parameterized(cur):
    cur.execute("SELECT * FROM t WHERE p = %s", (request.args.get("p"),))


# Plan 7 Task 9 (OWASP Benchmark shapes): .get with a default, list getters,
# the raw query string.
def from_cookie_default(cur):
    cur.execute("SELECT * FROM t WHERE c = '" + request.cookies.get("c", "none") + "'")  # expect-finding: py.sql-injection


def from_args_default(cur):
    cur.execute("SELECT * FROM t WHERE a = '" + request.args.get("a", "") + "'")  # expect-finding: py.sql-injection


def from_getlist(cur):
    values = request.form.getlist("v")
    cur.execute("SELECT * FROM t WHERE v = '" + values[0] + "'")  # expect-finding: py.sql-injection


def from_header_list(cur):
    headers = request.headers.getlist("X-Id")
    cur.execute("SELECT * FROM t WHERE h = '" + headers[0] + "'")  # expect-finding: py.sql-injection


def from_query_string(cur):
    qs = request.query_string.decode()
    cur.execute("SELECT * FROM t WHERE q = '" + qs + "'")  # expect-finding: py.sql-injection


# Final review: the fully-qualified flask.request form.
def from_flask_qualified(cur):
    import flask
    cur.execute("SELECT * FROM t WHERE a = '" + flask.request.args.get("a") + "'")  # expect-finding: py.sql-injection


def from_flask_form_qualified(cur):
    import flask
    cur.execute("SELECT * FROM t WHERE f = '" + flask.request.form["f"] + "'")  # expect-finding: py.sql-injection
