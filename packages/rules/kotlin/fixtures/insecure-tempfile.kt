import java.io.File

class InsecureTempfile {
    fun legacy(): File = File.createTempFile("upload", ".tmp") // expect-finding: kt.insecure-tempfile covers: java.io.File.createTempFile

    fun kotlinIo(): File = createTempFile("upload") // expect-finding: kt.insecure-tempfile covers: kotlin.io createTempFile

    // Hardened.
    fun safe(): Any = java.nio.file.Files.createTempFile("upload", ".tmp")
}
