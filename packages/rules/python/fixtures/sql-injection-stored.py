# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
import re


def vulnerable(cur):
    cur.execute("SELECT name FROM users WHERE id = 1")
    row = cur.fetchone()
    cur.execute("DELETE FROM audit WHERE name = '" + row[0] + "'")  # expect-finding: py.sql-injection-stored covers: DB-API cursor


def django_stored(cur, Report):
    rep = Report.objects.get(pk=1)
    cur.execute("SELECT * FROM " + rep.table_name)  # expect-finding: py.sql-injection-stored covers: Django ORM


def sqlalchemy_stored(session, Report, cur):
    rep = session.query(Report).first()
    cur.execute("SELECT * FROM " + rep.table_name)  # expect-finding: py.sql-injection-stored covers: SQLAlchemy


def safe(cur):
    cur.execute("SELECT name FROM users WHERE id = 1")
    row = cur.fetchone()
    cur.execute("DELETE FROM audit WHERE name = %s", (row[0],))


def guarded(cur):
    table = cur.fetchone()[0]
    if not re.fullmatch(r"[A-Za-z_]\w*", table):
        raise ValueError("bad table")
    cur.execute("DROP TABLE " + table)
