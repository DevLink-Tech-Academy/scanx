import org.springframework.web.bind.annotation.*;

// Fix pass: a @RestController's String return is the response body, not a view name.
@RestController
class FileLocations {
  @GetMapping("/files/{name}")
  public String loc(@PathVariable String name) {
    return "files/" + name;
  }
  @GetMapping("/u/{id}")
  public String url(@PathVariable String id) {
    return "users/" + id + ".json";
  }
  // The other sinks of the rule still report in a REST controller.
  @GetMapping("/fwd")
  public void fwd(@RequestParam String page, javax.servlet.http.HttpServletRequest request) throws Exception {
    request.getRequestDispatcher(page); // expect-finding: java.file-inclusion
  }
}
