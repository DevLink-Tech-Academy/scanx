package fixtures

import (
	"database/sql"
	"net/http"
)

func sqlInjectionVulnerable(r *http.Request, db *sql.DB) {
	id := r.FormValue("id")
	query := "SELECT * FROM users WHERE id = " + id
	db.Query(query) // expect-finding: go.sql-injection  covers: database/sql
}

// Hardened: the query text is a fixed literal and the user-controlled value
// travels as a bound placeholder argument.
func sqlInjectionSafe(r *http.Request, db *sql.DB) {
	userID := r.FormValue("id")
	db.Query("SELECT * FROM users WHERE id = $1", userID)
}

// Plan 7 Task 3: QueryRow / *Context variants and gorm Raw.
func sqlQueryRowVulnerable(r *http.Request, db *sql.DB) {
	db.QueryRow("SELECT * FROM users WHERE id = " + r.FormValue("id")) // expect-finding: go.sql-injection
}

func sqlQueryContextVulnerable(r *http.Request, db *sql.DB) {
	db.QueryContext(r.Context(), "SELECT * FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection
}

func sqlExecContextVulnerable(r *http.Request, db *sql.DB) {
	db.ExecContext(r.Context(), "DELETE FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection
}

func gormRawVulnerable(r *http.Request, gdb *gorm.DB) {
	gdb.Raw("SELECT * FROM users WHERE id = " + r.FormValue("id")) // expect-finding: go.sql-injection  covers: gorm
}

// Hardened: placeholder + bound argument on the context variant.
func sqlExecContextSafe(r *http.Request, db *sql.DB) {
	db.ExecContext(r.Context(), "DELETE FROM users WHERE id = $1", r.FormValue("id"))
}

// Hardened: a PREPARED statement's Query/QueryRow/Exec take bind values, not SQL
// text — a tainted argument there is a bound parameter (govwa SafeQueryGetData shape).
func preparedStmtSafe(r *http.Request, db *sql.DB) {
	stmt, _ := db.Prepare("SELECT * FROM users WHERE id = ?")
	stmt.QueryRow(r.FormValue("id"))
	stmt.Exec(r.FormValue("id"))
}

// Depth parity: gorm query-builder clauses with a built string.
func gormWhereVulnerable(r *http.Request, db *gorm.DB) {
	var users []User
	db.Where("name = '" + r.FormValue("name") + "'").Find(&users) // expect-finding: go.sql-injection  covers: gorm query builder
}

func gormOrderVulnerable(r *http.Request, db *gorm.DB) {
	var users []User
	db.Order(r.FormValue("sort")).Find(&users) // expect-finding: go.sql-injection
}

func gormModelSelectVulnerable(r *http.Request, db *gorm.DB) {
	db.Model(&User{}).Select(r.FormValue("cols")) // expect-finding: go.sql-injection
}

func gormJoinsVulnerable(r *http.Request, tx *gorm.DB) {
	tx.Joins("JOIN orders ON " + r.FormValue("on")) // expect-finding: go.sql-injection
}

func gormGroupHavingVulnerable(r *http.Request, db *gorm.DB) {
	db.Group(r.FormValue("g")).Having("count(*) > " + r.FormValue("n")) // expect-finding: go.sql-injection
}

// Hardened: placeholders, struct / map conditions, fixed clauses.
func gormBuilderSafe(r *http.Request, db *gorm.DB) {
	var users []User
	db.Where("name = ?", r.FormValue("name")).Find(&users)
	db.Where(&User{Name: r.FormValue("name")}).Find(&users)
	db.Where(map[string]interface{}{"name": r.FormValue("name")}).Find(&users)
	db.Order("created_at desc").Select("id, name").Joins("JOIN orders ON orders.user_id = users.id").Find(&users)
	db.Group("role").Having("count(*) > ?", r.FormValue("n"))
}

// Hardened: Where / Select / Order on non-database receivers.
func notGormSafe(r *http.Request, q Query, sel Selector) {
	q.Where(r.FormValue("name"))
	sel.Select(r.FormValue("opt"))
}

// Depth parity: sqlx.
func sqlxQueryxVulnerable(r *http.Request, db *sqlx.DB) {
	db.Queryx("SELECT * FROM users WHERE id = " + r.FormValue("id")) // expect-finding: go.sql-injection  covers: sqlx
}

func sqlxQueryRowxVulnerable(r *http.Request, db *sqlx.DB) {
	db.QueryRowx("SELECT * FROM users WHERE id = " + r.FormValue("id")) // expect-finding: go.sql-injection
}

func sqlxSelectVulnerable(r *http.Request, db *sqlx.DB) {
	var users []User
	db.Select(&users, "SELECT * FROM users WHERE name = '"+r.FormValue("name")+"'") // expect-finding: go.sql-injection
}

func sqlxGetVulnerable(r *http.Request, db *sqlx.DB) {
	var u User
	db.Get(&u, "SELECT * FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection
}

func sqlxMustExecVulnerable(r *http.Request, db *sqlx.DB) {
	db.MustExec("DELETE FROM users WHERE id = " + r.FormValue("id")) // expect-finding: go.sql-injection
}

func sqlxNamedExecVulnerable(r *http.Request, db *sqlx.DB) {
	db.NamedExec("UPDATE users SET name = '"+r.FormValue("name")+"' WHERE id = :id", map[string]interface{}{"id": 1}) // expect-finding: go.sql-injection
}

// Hardened: sqlx with bound parameters; a cache Get with a user key is not SQL.
func sqlxSafe(r *http.Request, db *sqlx.DB, cache Cache) {
	var u User
	var users []User
	db.Queryx("SELECT * FROM users WHERE id = $1", r.FormValue("id"))
	db.Get(&u, "SELECT * FROM users WHERE id = $1", r.FormValue("id"))
	db.Select(&users, "SELECT * FROM users WHERE name = $1", r.FormValue("name"))
	db.MustExec("DELETE FROM users WHERE id = $1", r.FormValue("id"))
	db.NamedExec("UPDATE users SET name = :name WHERE id = :id", map[string]interface{}{"name": r.FormValue("name"), "id": 1})
	cache.Get(r.Context(), r.FormValue("key"))
}

// Depth parity: pgx / pgxpool take the context first.
func pgxQueryVulnerable(r *http.Request, conn *pgx.Conn) {
	conn.Query(r.Context(), "SELECT * FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection  covers: pgx
}

func pgxQueryRowVulnerable(ctx context.Context, r *http.Request, conn *pgx.Conn) {
	conn.QueryRow(ctx, "SELECT * FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection
}

func pgxpoolExecVulnerable(r *http.Request, pool *pgxpool.Pool) {
	pool.Exec(context.Background(), "DELETE FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection
}

// Hardened: pgx placeholders; database/sql bound args in the second position stay clean.
func pgxSafe(ctx context.Context, r *http.Request, conn *pgx.Conn, pool *pgxpool.Pool, db *sql.DB) {
	conn.Query(ctx, "SELECT * FROM users WHERE id = $1", r.FormValue("id"))
	pool.Exec(ctx, "DELETE FROM users WHERE id = $1", r.FormValue("id"))
	db.Exec("DELETE FROM users WHERE id = $1", r.FormValue("id"))
	db.QueryRow("SELECT * FROM users WHERE id = $1", r.FormValue("id"))
}

// Depth parity: gorm / sqlx handles held in struct fields.
func (s *Store) gormFieldVulnerable(r *http.Request) {
	var users []User
	built := "name = '" + r.FormValue("name") + "'"
	s.db.Where(built).Find(&users) // expect-finding: go.sql-injection
}

func (h *Handler) gormFieldDBVulnerable(r *http.Request) {
	var users []User
	h.DB.Where("name = '" + r.FormValue("name") + "'").Find(&users) // expect-finding: go.sql-injection
}

func (s *Store) sqlxFieldVulnerable(r *http.Request) {
	var u User
	s.db.Get(&u, "SELECT * FROM users WHERE id = "+r.FormValue("id")) // expect-finding: go.sql-injection
}

// Hardened: Get / Select on a config / options object is not sqlx; a field chain
// that is not a database handle is not gorm.
func (h *Handler) notSqlxSafe(r *http.Request, cfg Config) {
	var u User
	var opts []string
	cfg.Get(&u, r.FormValue("owner"))
	cfg.Select(&opts, r.FormValue("key"))
	h.query.Where(r.FormValue("name"))
}
