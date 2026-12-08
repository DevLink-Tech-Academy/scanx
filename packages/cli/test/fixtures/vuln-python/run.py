# run.py — intra flow
from flask import request
import os


def run():
    line = request.form["line"]
    os.system(line)  # seeded: py.cmd-injection
