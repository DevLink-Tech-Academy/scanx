// store/store.go
package store

import "database/sql"

type Store struct {
	db *sql.DB
}

func (s *Store) FindById(id string) {
	q := "SELECT * FROM users WHERE id = '" + id + "'"
	s.db.Query(q) // seeded: go.sql-injection (via caller)
}
