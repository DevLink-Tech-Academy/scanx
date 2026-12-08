import javax.servlet.http.HttpServletRequest

class UnboundedRead {
    fun body(request: HttpServletRequest): ByteArray {
        return request.inputStream.readBytes() // expect-finding: kt.unbounded-read covers: Servlet API
    }

    // Not the request: a local file.
    fun local(file: java.io.File): ByteArray {
        return file.inputStream().readBytes()
    }

    fun resource(res: org.springframework.core.io.Resource): ByteArray {
        return res.inputStream.readBytes()
    }

    // Hardened: bounded.
    fun bodySafe(request: HttpServletRequest): ByteArray {
        return BoundedInputStream(request.inputStream, 1L shl 20).readBytes()
    }

    // Depth: Apache Commons IO.
    fun commons(request: HttpServletRequest): ByteArray {
        return IOUtils.toByteArray(request.inputStream) // expect-finding: kt.unbounded-read covers: Apache Commons IO
    }

    // Hardened: bounded.
    fun commonsSafe(request: HttpServletRequest): ByteArray {
        return IOUtils.toByteArray(BoundedInputStream(request.inputStream, 1L shl 20))
    }

    // Depth: Ktor.
    suspend fun ktorText(call: ApplicationCall): String {
        return call.receiveText() // expect-finding: kt.unbounded-read covers: Ktor
    }

    suspend fun ktorBytes(call: ApplicationCall): ByteArray {
        return call.receive<ByteArray>() // expect-finding: kt.unbounded-read covers: Ktor
    }

    // Hardened: the Content-Length is checked first.
    suspend fun ktorSafe(call: ApplicationCall): String {
        val len = call.request.contentLength() ?: 0L
        if (len > 1_048_576L) throw IllegalArgumentException("too large")
        return call.receiveText()
    }

    // A typed DTO, not the raw body.
    suspend fun ktorDto(call: ApplicationCall): Item {
        return call.receive<Item>()
    }

    // Not the Ktor call: an ordinary receiver of the same method name.
    fun channelText(channel: Channel): String {
        return channel.receiveText()
    }
}
