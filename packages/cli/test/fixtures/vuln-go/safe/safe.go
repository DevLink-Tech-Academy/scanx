// safe/safe.go — silent
package safe

import (
	"database/sql"
	"os/exec"
)

func Ok(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = $1", id)
	exec.Command("ls", "-l")
}
