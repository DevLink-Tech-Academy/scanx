import re
from flask import request


def search(text):
    return re.search(request.args.get("q"), text)  # expect-finding: py.regex-injection covers: re


# Hardened: escaped.
def search_safe(text):
    return re.search(re.escape(request.args.get("q")), text)

# Depth phase 1: the third-party regex module.
def regex_module(text):
    import regex
    q = request.args.get("q")
    a = regex.compile(q)  # expect-finding: py.regex-injection covers: regex
    b = regex.search(q, text)  # expect-finding: py.regex-injection covers: regex
    c = regex.match(q, text)  # expect-finding: py.regex-injection covers: regex
    return a, b, c


# Hardened: escaped.
def regex_module_safe(text):
    import regex
    return regex.search(regex.escape(request.args.get("q")), text)


def regex_module_sub(text):
    import regex
    return regex.sub(request.args.get("q"), "", text)  # expect-finding: py.regex-injection covers: regex


# Hardened: `regex` naming a compiled pattern; the request value is the subject.
def compiled_named_regex():
    regex = re.compile(r"\d+")
    q = request.args.get("q")
    return regex.search(q), regex.sub("", q), regex.findall(q)
