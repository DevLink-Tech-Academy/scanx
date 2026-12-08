import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse

class FileInclusion {
    fun page(request: HttpServletRequest, response: HttpServletResponse) {
        val page = request.getParameter("page")
        request.getRequestDispatcher(page).include(request, response) // expect-finding: kt.file-inclusion covers: Servlet RequestDispatcher
    }

    // Hardened: fixed view.
    fun pageSafe(request: HttpServletRequest, response: HttpServletResponse) {
        request.getRequestDispatcher("/WEB-INF/home.jsp").include(request, response)
    }
}
