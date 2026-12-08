from flask import request


def dispatch(handler):
    return getattr(handler, request.args.get("action"))()  # expect-finding: py.unsafe-reflection covers: getattr


def by_global():
    return globals()[request.args.get("fn")]()  # expect-finding: py.unsafe-reflection covers: globals / locals


# Hardened: constant attribute.
def fixed(handler):
    return getattr(handler, "index")()


# Depth phase 3: operator.attrgetter / methodcaller with a user-chosen name.
def by_attrgetter(obj):
    import operator
    return operator.attrgetter(request.args.get("field"))(obj)  # expect-finding: py.unsafe-reflection covers: operator.attrgetter


def by_methodcaller(obj):
    from operator import methodcaller
    return methodcaller(request.form["action"])(obj)  # expect-finding: py.unsafe-reflection covers: operator.attrgetter


# Hardened: constant names; the user value only as a call argument.
def by_attrgetter_fixed(obj):
    import operator
    operator.attrgetter("name", "email")(obj)
    return operator.methodcaller("lookup", request.args.get("q"))(obj)
