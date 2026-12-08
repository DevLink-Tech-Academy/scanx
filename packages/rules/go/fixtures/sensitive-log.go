package fixtures

import (
	"log"
	"net/http"
)

func login(r *http.Request) {
	log.Printf("login %s %s", r.FormValue("user"), r.FormValue("password")) // expect-finding: go.sensitive-log  covers: log
}

// Hardened: non-sensitive field.
func loginSafe(r *http.Request) {
	log.Printf("login %s", r.FormValue("user"))
}

// Plan 12 Task 12: a field named like a secret reaches a log; masked is fine.
func audit(u User, logger *zap.SugaredLogger) {
	log.Printf("user %s password %s", u.Email, u.Password) // expect-finding: go.sensitive-log
	logger.Infof("card %s", mask(u.CardNumber))
}

// Depth parity: zap, logrus and log/slog.
func auditZap(u User, sugar *zap.SugaredLogger) {
	sugar.Infow("login", "password", u.Password) // expect-finding: go.sensitive-log  covers: zap
}

func auditLogrus(u User) {
	logrus.Infof("token %s", u.Token) // expect-finding: go.sensitive-log  covers: logrus
}

func auditSlog(u User) {
	slog.Info("login", "secret", u.Secret) // expect-finding: go.sensitive-log  covers: log/slog
}

// Hardened: no secret field.
func auditSlogSafe(u User) {
	slog.Info("login", "email", u.Email)
}

// Depth parity phase 3: zerolog event chains.
func auditZerolog(u User) {
	log.Info().Str("password", u.Password).Msg("login") // expect-finding: go.sensitive-log  covers: zerolog
	logger.Debug().Str("user", u.Email).Interface("token", u.Token).Send() // expect-finding: go.sensitive-log
}

// Hardened: no secret on the event, and Str on a non-log builder.
func auditZerologSafe(u User) {
	log.Info().Str("user", u.Email).Msg("login")
	form.Str("password", u.Password)
}
