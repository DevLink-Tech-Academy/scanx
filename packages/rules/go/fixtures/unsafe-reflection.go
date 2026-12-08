package fixtures

import (
	"net/http"
	"reflect"
)

func dispatch(r *http.Request, svc interface{}) {
	reflect.ValueOf(svc).MethodByName(r.FormValue("action")).Call(nil) // expect-finding: go.unsafe-reflection  covers: reflect
}

// Hardened: constant method name.
func fixed(svc interface{}) {
	reflect.ValueOf(svc).MethodByName("Index").Call(nil)
}
