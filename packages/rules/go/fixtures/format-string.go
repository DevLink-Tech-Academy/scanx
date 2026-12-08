package fixtures

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
)

func greet(r *http.Request) string {
	return fmt.Sprintf(r.FormValue("tpl"), "user") // expect-finding: go.format-string  covers: fmt
}

// Hardened: constant format.
func greetSafe(r *http.Request) string {
	return fmt.Sprintf("Hello %s", r.FormValue("name"))
}

// Hardened: the standard database error idiom — db.Query's results are not
// request data, whatever the receiver's method is called.
func dbIdiom(db *sql.DB) {
	rows, err := db.Query("SELECT 1")
	if err != nil {
		log.Printf(err.Error())
	}
	_ = rows
}

// Depth parity: log.Printf.
func logIt(r *http.Request) {
	log.Printf(r.FormValue("msg")) // expect-finding: go.format-string  covers: log
}

// Hardened: constant format.
func logItSafe(r *http.Request) {
	log.Printf("msg=%s", r.FormValue("msg"))
}

// Depth parity: logrus and zap SugaredLogger printf-style methods.
func logrusIt(r *http.Request) {
	logrus.Infof(r.FormValue("msg")) // expect-finding: go.format-string  covers: logrus / zap
}

func logrusEntryIt(r *http.Request) {
	logrus.WithField("svc", "api").Errorf("failed: " + r.FormValue("msg")) // expect-finding: go.format-string
}

func zapIt(r *http.Request, sugar *zap.SugaredLogger) {
	sugar.Errorf(r.FormValue("msg")) // expect-finding: go.format-string
}

func zapLoggerIt(r *http.Request, logger *zap.SugaredLogger) {
	logger.Infof("user " + r.FormValue("name")) // expect-finding: go.format-string
}

// Hardened: constant format; a non-logger Errorf receiver is not a logger.
func logrusSafe(r *http.Request, sugar *zap.SugaredLogger, v Validator) {
	logrus.Infof("msg=%s", r.FormValue("msg"))
	sugar.Errorf("msg=%s", r.FormValue("msg"))
	v.Errorf(r.FormValue("msg"))
}

// Depth parity: a logger reached through a field or an accessor (echo c.Logger(), s.log).
func (s *Server) loggerFieldIt(r *http.Request, c echo.Context) {
	c.Logger().Infof(r.FormValue("msg")) // expect-finding: go.format-string
	s.log.Errorf("failed: " + r.FormValue("msg")) // expect-finding: go.format-string
}

// Hardened: a test's t.Errorf / a form's Errorf through a field is not a logger.
func (s *Server) loggerFieldSafe(r *http.Request, c echo.Context) {
	c.Logger().Infof("msg=%s", r.FormValue("msg"))
	s.form.Errorf(r.FormValue("msg"))
}
