import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

class FileInclusion {
  void page(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String page = request.getParameter("page");
    request.getRequestDispatcher(page).include(request, response); // expect-finding: java.file-inclusion  covers: Servlet RequestDispatcher
  }
  // Hardened: fixed view.
  void pageSafe(HttpServletRequest request, HttpServletResponse response) throws Exception {
    request.getRequestDispatcher("/WEB-INF/home.jsp").include(request, response);
  }
}

// Depth (phase 3): Spring MVC resolves a request-built view name (template / view injection).
@Controller
class ViewNames {
  @GetMapping("/doc")
  public ModelAndView doc(@RequestParam("section") String section) {
    return new ModelAndView("docs/" + section); // expect-finding: java.file-inclusion  covers: Spring MVC view name
  }
  @GetMapping("/lang")
  public String lang(@RequestParam("lang") String lang) {
    return "user/" + lang + "/welcome"; // expect-finding: java.file-inclusion
  }
  @GetMapping("/page")
  public ModelAndView page(@RequestParam("p") String p, ModelAndView mav) {
    mav.setViewName(p); // expect-finding: java.file-inclusion
    return mav;
  }
  // Hardened: fixed view names; the request value only feeds the model.
  @GetMapping("/home")
  public ModelAndView home(@RequestParam("q") String q) {
    return new ModelAndView("home", "q", q);
  }
  @GetMapping("/home2")
  public String home2(@RequestParam("q") String q, Model model) {
    model.addAttribute("q", q);
    return "home";
  }
  // Not a view lookup: a redirect target, and a greeting body.
  @GetMapping("/go")
  public String go(@RequestParam("id") String id) {
    return "redirect:/user/" + id;
  }
  @GetMapping("/hello")
  public String hello(@RequestParam("name") String name) {
    return "Hello " + name + "!";
  }
}

// Fix pass: a @ResponseBody handler's String return is the response body, not a view.
@Controller
class BodyViews {
  @GetMapping("/loc") // expect-finding: java.xss
  @ResponseBody
  public String loc(@RequestParam("name") String name) {
    return "files/" + name;
  }
}
