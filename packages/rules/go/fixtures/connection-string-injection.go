// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
package main

import (
	"database/sql"
	"net/http"
	"os"
)

func vulnerable(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	sql.Open("postgres", "host="+host+" dbname=app") // expect-finding: go.connection-string-injection  covers: database/sql
}

// Hardened: from the environment.
func safe() {
	sql.Open("postgres", os.Getenv("DATABASE_URL"))
}

// Depth parity: gorm and pgx connection strings.
func vulnerableGorm(r *http.Request) {
	dsn := "host=" + r.URL.Query().Get("host") + " dbname=app"
	gorm.Open(postgres.Open(dsn), &gorm.Config{}) // expect-finding: go.connection-string-injection  covers: gorm
}

func vulnerablePgx(r *http.Request) {
	pgx.Connect(r.Context(), "postgres://app@"+r.URL.Query().Get("host")+"/app") // expect-finding: go.connection-string-injection  covers: pgx
}

// Hardened: from the environment.
func safePgx(r *http.Request) {
	pgx.Connect(r.Context(), os.Getenv("DATABASE_URL"))
}

// Depth parity: sqlx connection helpers.
func vulnerableSqlx(r *http.Request) {
	sqlx.Connect("postgres", "host="+r.URL.Query().Get("host")+" dbname=app") // expect-finding: go.connection-string-injection  covers: sqlx
}

func vulnerableSqlxOpen(r *http.Request) {
	sqlx.Open("postgres", "host="+r.URL.Query().Get("host")) // expect-finding: go.connection-string-injection
}

func vulnerableSqlxMust(r *http.Request) {
	sqlx.MustConnect("postgres", "host="+r.URL.Query().Get("host")) // expect-finding: go.connection-string-injection
}

// Hardened: from the environment.
func safeSqlx() {
	sqlx.Connect("postgres", os.Getenv("DATABASE_URL"))
}

// Depth parity: mongo-go-driver client URI.
func vulnerableMongo(r *http.Request) {
	opts := options.Client().ApplyURI("mongodb://" + r.URL.Query().Get("host") + "/app") // expect-finding: go.connection-string-injection  covers: mongo-go-driver
	mongo.Connect(r.Context(), opts)
}

// Hardened: from the environment.
func safeMongo(r *http.Request) {
	opts := options.Client().ApplyURI(os.Getenv("MONGO_URL"))
	mongo.Connect(r.Context(), opts)
}
