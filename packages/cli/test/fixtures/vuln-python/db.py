# db.py — parameter reaches the sink (called cross-file from app.py)


def find(id):
    q = "SELECT * FROM users WHERE id = '" + id + "'"
    cur.execute(q)  # seeded: py.sql-injection (via caller)
