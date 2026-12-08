// Plan 12 Task 9: struct fields holding a secret serialized under a json name.
package fixtures

type User struct {
	ID       uint   `json:"id"`
	Password string `json:"password"` // expect-finding: go.sensitive-field-serialized  covers: encoding/json
	Token    string `json:"-"`
	Name     string `json:"name"`
}

// Final review I8: a request struct is decoded from the client, never serialized to it,
// and returning the token is the purpose of an auth response.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type TokenResponse struct {
	Token string `json:"token"`
}

// Depth parity phase 3: a JSON model (its other fields carry json tags) with an
// exported, untagged secret field: encoding/json serializes it as "Password".
// Reported on the struct's type line (an untagged field is not a pattern fragment).
type Account struct { // expect-finding: go.sensitive-field-serialized  covers: untagged struct fields
	ID       uint   `json:"id"`
	Email    string `json:"email"`
	Password string
}

type Session struct { // expect-finding: go.sensitive-field-serialized
	Secret string
	UserID uint `json:"user_id"`
}

// Hardened: excluded with json:"-"; an unexported field is never serialized; a
// struct with no json tags at all (configuration) is not a JSON model; an input struct.
type AccountSafe struct {
	ID       uint   `json:"id"`
	Password string `json:"-"`
	secret   string
	PasswordPolicy string
}

type DatabaseConfig struct {
	Host     string
	Password string
}

type AccountRequest struct {
	Email    string `json:"email"`
	Password string
}

// Fix pass: a tagged configuration struct (its password is not a client response)
// and a hardware pin number.
type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Password string
}

type LED struct {
	Name string `json:"name"`
	Pin  int
}
