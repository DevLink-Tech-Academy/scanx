from flask import request


def code_injection_vulnerable_eval():
    expr = request.args.get("expr")
    eval(expr)  # expect-finding: py.code-injection covers: eval / exec


def code_injection_vulnerable_exec():
    code = request.form["code"]
    exec(code)  # expect-finding: py.code-injection covers: eval / exec


# Django source shape (Plan 5 Task 9, PyGoat ground-truthing): request.POST is
# Django's read API, distinct from Flask's request.form — same taint origin,
# different framework attribute chain, so it gets its own fixture line rather
# than reusing the Flask-shaped one above.
def code_injection_vulnerable_django_post():
    expression = request.POST.get("expression")
    eval(expression)  # expect-finding: py.code-injection


# Hardened: the argument is a fixed literal, so no user-controlled value ever
# reaches eval/exec.
def code_injection_safe():
    eval("1 + 1")


# PIL ImageMath.eval sink (Plan 6, Task 6, PyGoat ground-truthing): a
# distinct sink shape from the bare eval/exec pair above — the callee is an
# attribute expression, not a bare identifier, and the real call is
# multi-argument (expression string plus keyword image operands). Added
# because PyGoat's a9_lab2 flow reaches this exact shape (see
# validate-live.mjs's PyGoat near-miss table) — the trailing `...` covers
# the img=/b=/r=/g= keyword arguments the same way eval($DATA) alone could
# not.
def code_injection_vulnerable_imagemath():
    expr = request.args.get("expr")
    ImageMath.eval(expr, x=1)  # expect-finding: py.code-injection covers: PIL ImageMath


# Hardened: the expression is a fixed literal, so no user-controlled value
# ever reaches ImageMath.eval.
def code_injection_safe_imagemath():
    ImageMath.eval("1 + 1")


# Plan 7 Task 7: compile() builds a code object from the same untrusted text.
def code_injection_compile():
    src = request.args.get("src")
    return compile(src, "<user>", "exec")  # expect-finding: py.code-injection covers: compile

# Depth phase 1: pandas expression evaluation.
def code_injection_pandas_query(df):
    expr = request.args.get("filter")
    return df.query(expr)  # expect-finding: py.code-injection covers: pandas


def code_injection_pandas_df_eval(df):
    return df.eval(request.args.get("expr"))  # expect-finding: py.code-injection covers: pandas


def code_injection_pandas_eval():
    import pandas as pd
    return pd.eval(request.form["expr"])  # expect-finding: py.code-injection covers: pandas


# Hardened: constant expressions; user data only as a local variable (@v).
def code_injection_pandas_safe(df):
    import pandas as pd
    v = request.args.get("v")
    pd.eval("1 + 2")
    df.eval("total = a + b")
    return df.query("price > @v")


# Depth phase 1: the code module's interactive interpreter.
def code_injection_interpreter():
    import code
    src = request.form["src"]
    code.InteractiveInterpreter().runsource(src)  # expect-finding: py.code-injection covers: code


def code_injection_console():
    import code
    console = code.InteractiveConsole()
    console.push(request.form["line"])  # expect-finding: py.code-injection covers: code


# Hardened: constant source; an unrelated list push.
def code_injection_code_safe(queue):
    import code
    interp = code.InteractiveInterpreter()
    interp.runsource("print(1)")
    queue.push(request.form["line"])
