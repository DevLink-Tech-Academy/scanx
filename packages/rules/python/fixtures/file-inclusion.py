import importlib
from flask import request


def load_plugin():
    return importlib.import_module("plugins." + request.args.get("name"))  # expect-finding: py.file-inclusion covers: importlib


def load_dunder():
    return __import__(request.args.get("mod"))  # expect-finding: py.file-inclusion covers: __import__


# Hardened: literal module name.
def load_fixed():
    return importlib.import_module("plugins.default")


# Depth phase 3: runpy and importlib.util file locations.
def run_script():
    import runpy
    return runpy.run_path(request.args.get("script"))  # expect-finding: py.file-inclusion covers: runpy


def run_module():
    import runpy
    return runpy.run_module("tasks." + request.form["task"])  # expect-finding: py.file-inclusion covers: runpy


def load_spec():
    import importlib.util
    spec = importlib.util.spec_from_file_location("plugin", request.args.get("path"))  # expect-finding: py.file-inclusion covers: runpy
    return spec


# Hardened: fixed script / module / location.
def run_fixed():
    import runpy
    import importlib.util
    runpy.run_path("/srv/scripts/nightly.py")
    runpy.run_module("tasks.nightly")
    return importlib.util.spec_from_file_location(request.args.get("name"), "/srv/plugins/core.py")
