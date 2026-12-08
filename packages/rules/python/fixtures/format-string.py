from flask import request


def render(user):
    return request.args.get("tpl").format(user=user)  # expect-finding: py.format-string covers: str.format


# Hardened: constant template.
def render_safe(user):
    return "Hello {user}".format(user=request.args.get("name"))

# Depth phase 1: string.Formatter().format / vformat on a user template.
def render_formatter(user):
    import string
    return string.Formatter().format(request.args.get("tpl"), user=user)  # expect-finding: py.format-string covers: string.Formatter


def render_vformat(user):
    import string
    formatter = string.Formatter()
    return formatter.vformat(request.form["tpl"], (), {"user": user})  # expect-finding: py.format-string covers: string.Formatter


# Hardened: constant template, user data as an argument.
def render_formatter_safe():
    import string
    formatter = string.Formatter()
    string.Formatter().format("Hello {name}", name=request.args.get("name"))
    return formatter.vformat("Hello {name}", (), {"name": request.args.get("name")})


# Hardened: a Pygments / number formatter's format() takes tokens / a value, not a template.
def highlight(lexer, outfile, number_formatter):
    from pygments import lex
    from pygments.formatters import HtmlFormatter
    formatter = HtmlFormatter()
    formatter.format(lex(request.args.get("code"), lexer), outfile)
    html_formatter = HtmlFormatter()
    html_formatter.format(request.args.get("code"), outfile)
    return number_formatter.format(request.args.get("amount"))
