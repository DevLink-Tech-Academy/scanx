from flask import request


def sql_injection_vulnerable(cur):
    user_id = request.args.get("id")
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cur.execute(query)  # expect-finding: py.sql-injection covers: DB-API cursor


def sql_injection_vulnerable_params(cur):
    name = request.form["name"]
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur.execute(query, ())  # expect-finding: py.sql-injection


# Hardened: the query text is a fixed literal and the user-controlled value
# travels as a bound placeholder argument.
def sql_injection_safe(cur):
    user_id = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))


# Django ORM raw() sink (Plan 6, Task 6, PyGoat ground-truthing): a two-hop
# attribute chain (`$M.objects.raw(...)`), distinct sink shape from the
# DB-API `$CUR.execute(...)` pair above. Added because PyGoat's sql_lab/
# injection_sql_lab flows reach this exact shape (see validate-live.mjs's
# PyGoat near-miss table) — the trailing `...` covers ORM raw()'s optional
# params-list second argument the same way `$CUR.execute($DATA, ...)` covers
# execute()'s.
def sql_injection_vulnerable_orm_raw(Model):
    user_id = request.args.get("id")
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    Model.objects.raw(query)  # expect-finding: py.sql-injection covers: Django ORM


# Hardened: the query text is a fixed literal, so no user-controlled value
# ever reaches the ORM raw() call.
def sql_injection_safe_orm_raw(Model):
    Model.objects.raw("SELECT * FROM users WHERE id = 1")


# Plan 7 Task 3: executemany, SQLAlchemy text(), Django extra()/RawSQL.
def sql_injection_executemany(cur):
    name = request.args.get("name")
    cur.executemany("INSERT INTO t VALUES ('" + name + "')", [])  # expect-finding: py.sql-injection


def sql_injection_sqlalchemy_text(session):
    name = request.args.get("name")
    session.execute(text("SELECT * FROM users WHERE name = '" + name + "'"))  # expect-finding: py.sql-injection covers: SQLAlchemy


def sql_injection_django_extra(qs):
    order = request.GET.get("order")
    qs.extra(where=["1=1"], order_by=[order])
    qs.extra("name = '" + order + "'")  # expect-finding: py.sql-injection covers: Django ORM


def sql_injection_rawsql(qs):
    col = request.GET.get("col")
    qs.annotate(v=RawSQL("SELECT " + col, ()))  # expect-finding: py.sql-injection covers: Django ORM


# Hardened: bound parameters to text().
def sql_injection_sqlalchemy_safe(session):
    session.execute(text("SELECT * FROM users WHERE name = :n"), {"n": request.args.get("name")})

# Depth phase 1: asyncpg fetch / fetchrow / fetchval.
async def sql_injection_asyncpg(conn):
    name = request.args.get("name")
    rows = await conn.fetch("SELECT * FROM users WHERE name = '" + name + "'")  # expect-finding: py.sql-injection covers: asyncpg
    row = await conn.fetchrow("SELECT * FROM users WHERE name = '" + name + "'")  # expect-finding: py.sql-injection covers: asyncpg
    n = await conn.fetchval("SELECT count(*) FROM users WHERE name = '" + name + "'")  # expect-finding: py.sql-injection covers: asyncpg
    return rows, row, n


# Hardened: $1 placeholder; an HTTP client fetch is not a query.
async def sql_injection_asyncpg_safe(conn, client):
    name = request.args.get("name")
    await client.fetch(request.args.get("url"))
    return await conn.fetch("SELECT * FROM users WHERE name = $1", name)


# Depth phase 1: Peewee execute_sql / Model.raw / SQL.
def sql_injection_peewee(db, User):
    name = request.args.get("name")
    db.execute_sql("SELECT * FROM users WHERE name = '" + name + "'")  # expect-finding: py.sql-injection covers: Peewee
    User.raw("SELECT * FROM users WHERE name = '" + name + "'")  # expect-finding: py.sql-injection covers: Peewee
    return User.select().where(SQL("name = '" + name + "'"))  # expect-finding: py.sql-injection covers: Peewee


# Hardened: bound parameters.
def sql_injection_peewee_safe(db, User):
    name = request.args.get("name")
    db.execute_sql("SELECT * FROM users WHERE name = %s", (name,))
    User.raw("SELECT * FROM users WHERE name = %s", name)
    return User.select().where(SQL("name = %s", [name]))


# Depth phase 1: pandas.read_sql / read_sql_query.
def sql_injection_pandas(con):
    import pandas as pd
    name = request.args.get("name")
    a = pd.read_sql("SELECT * FROM users WHERE name = '" + name + "'", con)  # expect-finding: py.sql-injection covers: pandas
    b = pd.read_sql_query("SELECT * FROM users WHERE name = '" + name + "'", con)  # expect-finding: py.sql-injection covers: pandas
    return a, b


# Hardened: params= binds the value.
def sql_injection_pandas_safe(con):
    import pandas as pd
    return pd.read_sql_query("SELECT * FROM users WHERE name = ?", con, params=(request.args.get("name"),))
