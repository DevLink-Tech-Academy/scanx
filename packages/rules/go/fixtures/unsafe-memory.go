package fixtures

import "unsafe"

func peek(p *byte, off uintptr) byte {
	return *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + off)) // expect-finding: go.unsafe-memory  covers: unsafe
}

// Hardened: bounds-checked slice access.
func peekSafe(b []byte, off int) byte {
	return b[off]
}

// Depth parity (phase 5): cgo allocation / copy sized by a request value.
func cgoAlloc(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("size"))
	p := C.malloc(C.size_t(n)) // expect-finding: go.unsafe-memory  covers: cgo
	defer C.free(p)
}

func cgoCopy(c *gin.Context, dst, src unsafe.Pointer) []byte {
	n, _ := strconv.Atoi(c.Query("len"))
	C.memcpy(dst, src, C.size_t(n)) // expect-finding: go.unsafe-memory
	return C.GoBytes(src, C.int(n)) // expect-finding: go.unsafe-memory
}

// Hardened: a fixed size, and a size parsed from configuration rather than the request.
func cgoAllocSafe(cfg Config) {
	p := C.malloc(C.size_t(4096))
	defer C.free(p)
	n, _ := strconv.Atoi(cfg.BufferSize)
	q := C.malloc(C.size_t(n))
	defer C.free(q)
}
