package fixtures

import "regexp"

var email = regexp.MustCompile(`^([a-zA-Z0-9]+)*@example\.com$`) // expect-finding: go.redos  covers: regexp

// Hardened.
var safe = regexp.MustCompile(`^[a-zA-Z0-9]+@example\.com$`)

// Depth parity: dlclark/regexp2 backtracks, so a nested quantifier is a real ReDoS.
var email2 = regexp2.MustCompile(`^([a-zA-Z0-9]+)*@example\.com$`, regexp2.None) // expect-finding: go.redos  covers: regexp2

var email2c, _ = regexp2.Compile(`^(\w+\s?)+$`, 0) // expect-finding: go.redos

// Hardened: no nested quantifier; a possessive-free flat pattern.
var safe2 = regexp2.MustCompile(`^[a-zA-Z0-9]+@example\.com$`, regexp2.None)
