// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only second-order SQL)
package main

import "database/sql"

func vulnerable(db *sql.DB) {
	var name string
	db.QueryRow("SELECT name FROM users WHERE id = 1").Scan(&name)
	db.Exec("DELETE FROM audit WHERE name = '" + name + "'") // expect-finding: go.sql-injection-stored  covers: database/sql
}

// Hardened: bound as a parameter.
func safe(db *sql.DB) {
	var name string
	db.QueryRow("SELECT name FROM users WHERE id = 1").Scan(&name)
	db.Exec("DELETE FROM audit WHERE name = $1", name)
}

// Depth parity: gorm First fills a model that is concatenated into Raw.
func vulnerableGorm(gdb *gorm.DB) {
	var u User
	gdb.First(&u, 1)
	gdb.Raw("SELECT * FROM audit WHERE name = '" + u.Name + "'") // expect-finding: go.sql-injection-stored  covers: gorm
}

// Hardened: bound as a parameter.
func safeGorm(gdb *gorm.DB) {
	var u User
	gdb.First(&u, 1)
	gdb.Raw("SELECT * FROM audit WHERE name = ?", u.Name)
}

// Depth parity: sqlx Get / Select fill values that are concatenated into SQL.
func vulnerableSqlx(db *sqlx.DB) {
	var name string
	db.Get(&name, "SELECT name FROM users WHERE id = 1")
	db.MustExec("DELETE FROM audit WHERE name = '" + name + "'") // expect-finding: go.sql-injection-stored  covers: sqlx
}

func vulnerableSqlxSelect(db *sqlx.DB) {
	var names []string
	db.Select(&names, "SELECT name FROM users")
	db.Queryx("SELECT * FROM audit WHERE name = '" + names[0] + "'") // expect-finding: go.sql-injection-stored
}

// Hardened: bound as a parameter.
func safeSqlx(db *sqlx.DB) {
	var name string
	db.Get(&name, "SELECT name FROM users WHERE id = 1")
	db.MustExec("DELETE FROM audit WHERE name = $1", name)
	var other []string
	db.Select(&other, "SELECT name FROM audit WHERE name = $1", name)
}

// Depth parity: pgx rows scanned into a value that is concatenated into SQL.
func vulnerablePgx(ctx context.Context, conn *pgx.Conn) {
	var name string
	conn.QueryRow(ctx, "SELECT name FROM users WHERE id = 1").Scan(&name)
	conn.Exec(ctx, "DELETE FROM audit WHERE name = '"+name+"'") // expect-finding: go.sql-injection-stored  covers: pgx
}

// Hardened: bound as a parameter.
func safePgx(ctx context.Context, conn *pgx.Conn) {
	var name string
	conn.QueryRow(ctx, "SELECT name FROM users WHERE id = 1").Scan(&name)
	conn.Exec(ctx, "DELETE FROM audit WHERE name = $1", name)
}

// Hardened: a config / cache Get or Select filling &dest is not a stored database row.
func notStoredCfg(db *sql.DB, cfg Config) {
	var table string
	cfg.Get(&table, "audit.table")
	db.Exec("DELETE FROM " + table)
	var cols []string
	cfg.Select(&cols, "audit.cols")
	db.Exec("SELECT " + cols[0] + " FROM audit")
}

// Depth parity: sqlx through a struct-field handle.
func (s *Store) vulnerableSqlxField() {
	var name string
	s.db.Get(&name, "SELECT name FROM users WHERE id = 1")
	s.db.MustExec("DELETE FROM audit WHERE name = '" + name + "'") // expect-finding: go.sql-injection-stored
}
