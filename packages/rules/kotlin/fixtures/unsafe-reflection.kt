class UnsafeReflection {
    fun load(request: javax.servlet.http.HttpServletRequest) {
        val name = request.getParameter("cls")
        Class.forName(name) // expect-finding: kt.unsafe-reflection covers: Class.forName
        javaClass.getMethod(request.getParameter("m")) // expect-finding: kt.unsafe-reflection covers: java.lang.reflect
    }

    // Hardened: an allow-list map; a non-reflective getField on a record.
    fun loadSafe(request: javax.servlet.http.HttpServletRequest, handlers: Map<String, Runnable>, form: Form) {
        handlers[request.getParameter("cls")]?.run()
        form.getField(request.getParameter("f"))
    }
}

class Form { fun getField(name: String?): String? = name }

// Depth: ClassLoader.
class LoaderReflection {
    fun load(request: javax.servlet.http.HttpServletRequest, loader: ClassLoader) {
        val name = request.getParameter("cls")
        loader.loadClass(name) // expect-finding: kt.unsafe-reflection covers: ClassLoader
    }

    // Hardened: a fixed class name.
    fun loadSafe(loader: ClassLoader) {
        loader.loadClass("com.example.Plugin")
    }
}
