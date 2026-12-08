# safe.py — silent
from flask import request
import os


def ok(cur):
    user_id = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    os.system("ls -l")
