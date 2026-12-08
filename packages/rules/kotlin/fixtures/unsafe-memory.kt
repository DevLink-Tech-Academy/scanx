import sun.misc.Unsafe
import javax.servlet.http.HttpServletRequest

class UnsafeMemory {
    fun alloc(request: HttpServletRequest, unsafe: Unsafe): Long {
        val n = request.getParameter("n").toLong()
        return unsafe.allocateMemory(n) // expect-finding: kt.unsafe-memory covers: sun.misc.Unsafe
    }

    // The usual static-field name (Plan 14 review minor).
    fun allocUpper(request: HttpServletRequest): Long {
        val n = request.getParameter("n").toLong()
        return UNSAFE.allocateMemory(n) // expect-finding: kt.unsafe-memory
    }

    // Hardened: constant size.
    fun allocSafe(unsafe: Unsafe): Long = unsafe.allocateMemory(4096)
}
