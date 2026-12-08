import javax.servlet.http.HttpServletRequest

class TaintedAllocation {
    fun buf(request: HttpServletRequest): ByteArray {
        val n = request.getParameter("n").toInt()
        return ByteArray(n) // expect-finding: kt.tainted-allocation covers: Kotlin arrays
    }

    fun rep(request: HttpServletRequest): String {
        val n = request.getParameter("n").toInt()
        return "x".repeat(n) // expect-finding: kt.tainted-allocation covers: String.repeat
    }

    // Hardened: clamped.
    fun bufSafe(request: HttpServletRequest): ByteArray {
        val n = request.getParameter("n").toInt()
        return ByteArray(minOf(n, 4096))
    }

    // Depth: java.nio.ByteBuffer.
    fun nio(request: HttpServletRequest): java.nio.ByteBuffer {
        val n = request.getParameter("n").toInt()
        return ByteBuffer.allocate(n) // expect-finding: kt.tainted-allocation covers: java.nio.ByteBuffer
    }

    // Hardened: clamped.
    fun nioSafe(request: HttpServletRequest): java.nio.ByteBuffer {
        val n = request.getParameter("n").toInt()
        return ByteBuffer.allocate(n.coerceAtMost(4096))
    }
}
