package fixtures

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/mux"
)

// Shared source set (Plan 7 Task 2): each source feeds the same sql sink.
func fromPostForm(req *http.Request, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE a = " + req.PostFormValue("a")) // expect-finding: go.sql-injection
}

func fromHeader(req *http.Request, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE h = " + req.Header.Get("X-Tenant")) // expect-finding: go.sql-injection
}

func fromPath(req *http.Request, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE p = " + req.URL.Path) // expect-finding: go.sql-injection
}

func fromOtherReceiverName(request *http.Request, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE q = " + request.URL.Query().Get("q")) // expect-finding: go.sql-injection
}

func fromGinQuery(c *gin.Context, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE g = " + c.Query("g")) // expect-finding: go.sql-injection
}

func fromGinParam(c *gin.Context, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE p = " + c.Param("id")) // expect-finding: go.sql-injection
}

func fromGinPostForm(c *gin.Context, db *sql.DB) {
	db.Query("SELECT * FROM t WHERE f = " + c.PostForm("f")) // expect-finding: go.sql-injection
}

func fromMuxVars(req *http.Request, db *sql.DB) {
	vars := mux.Vars(req)
	db.Query("SELECT * FROM t WHERE v = " + vars["id"]) // expect-finding: go.sql-injection
}

// Hardened: constant query.
func constant(db *sql.DB) {
	db.Query("SELECT 1")
}
