package fixtures

const dbPassword = "hunter2hunter2" // expect-finding: go.hardcoded-credential  covers: variables and constants

type Config struct{ User, Password string }

func connect() Config {
	apiKey := "ak_live_12345678" // expect-finding: go.hardcoded-credential  covers: variables and constants
	_ = apiKey
	return Config{User: "app", Password: "Sup3rS3cret!"} // expect-finding: go.hardcoded-credential  covers: struct literals
}

// Hardened.
func connectSafe(getenv func(string) string) Config {
	return Config{User: "app", Password: getenv("DB_PASSWORD")}
}

// Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
// placeholder shape, plus "not supplied / provided / set") are not credentials.
const defaultApiKey = "notsupplied"
const smtpPassword = "not_provided"
const apiToken = "NOT_SET"
const adminPassword = "changeme"
const stripeApiKey = "your_api_key"
const appSecret = "<secret>"
const vaultToken = "${TOKEN}"
const jwtSecret = "xxxxxxxx"
const sessionSecret = "example-session-secret"
const ldapPassword = "%LDAP_PASSWORD%"

// A real value that merely starts with a placeholder word still counts.
const backupPassword = "notsupplied42!" // expect-finding: go.hardcoded-credential
