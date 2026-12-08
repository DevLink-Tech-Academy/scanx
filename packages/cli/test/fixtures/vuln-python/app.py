# app.py — source here, sink in db.py (cross-file)
from flask import request

from db import find


def lookup():
    q = request.args.get("q")
    find(q)  # taint crosses into db.find
