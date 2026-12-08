# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only the binding sources)
from fastapi import Depends, FastAPI

app = FastAPI()


# FastAPI binds body / query models from the request (Plan 12 route params).
@app.post("/reports")
def create(report: ReportIn, db=Depends(get_db)):
    db.execute("CREATE TABLE " + report.table_name + " (id int)")  # expect-finding: py.sql-injection


@app.get("/reports/{name}")
def by_name(name: str, cur: Cursor = Depends(get_cursor)):
    cur.execute("SELECT * FROM reports WHERE name = '" + name + "'")  # expect-finding: py.sql-injection
    cur.execute("SELECT * FROM reports WHERE name = %s", (name,))
