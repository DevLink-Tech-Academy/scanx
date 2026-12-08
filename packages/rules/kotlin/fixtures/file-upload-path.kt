import java.io.File
import org.springframework.web.multipart.MultipartFile

class FileUploadPath {
    fun save(file: MultipartFile) {
        val name = file.originalFilename
        file.transferTo(File("/srv/uploads/" + name)) // expect-finding: kt.file-upload-path covers: Spring MultipartFile
    }

    // Hardened: server-generated name.
    fun saveSafe(file: MultipartFile) {
        file.transferTo(File("/srv/uploads/fixed.bin"))
    }

    // Depth: Ktor multipart, PartData.FileItem.originalFileName into File(...).
    suspend fun ktor(multipart: MultiPartData) {
        multipart.forEachPart { part ->
            if (part is PartData.FileItem) {
                val name = part.originalFileName
                val target = File("/srv/uploads/" + name) // expect-finding: kt.file-upload-path covers: Ktor multipart
                part.streamProvider().use { input -> target.outputStream().use { input.copyTo(it) } }
            }
        }
    }

    // Hardened: only the name component / a server-generated name.
    suspend fun ktorSafe(multipart: MultiPartData) {
        multipart.forEachPart { part ->
            if (part is PartData.FileItem) {
                val name = File(part.originalFileName).name
                val target = File("/srv/uploads/" + name)
                val fixed = File("/srv/uploads/" + java.util.UUID.randomUUID())
                part.streamProvider().use { input -> target.outputStream().use { input.copyTo(it) } }
            }
        }
    }
}
