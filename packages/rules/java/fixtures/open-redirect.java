import javax.servlet.http.*;

class OpenRedirect {
  void servlet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.sendRedirect(request.getParameter("next")); // expect-finding: java.open-redirect  covers: Servlet API
  }
  Object spring(@RequestParam("next") String next) {
    return new RedirectView(next); // expect-finding: java.open-redirect  covers: Spring MVC
  }
  // Hardened: lookup-table indirection — the user picks a KEY, the target comes
  // from a server-side map (WebGoat OpenRedirectSecureController).
  private static final java.util.Map<Integer, String> DESTINATIONS = java.util.Map.of(1, "/welcome", 2, "/login");
  Object indirect(@RequestParam("destId") Integer destId) {
    String dest = DESTINATIONS.getOrDefault(destId, "/welcome");
    return new ModelAndView("redirect:" + dest);
  }
  // Hardened: constant target.
  void fixed(HttpServletResponse response) throws Exception {
    response.sendRedirect("/home");
  }
  // Depth: JAX-RS redirect responses.
  Response seeOther(@QueryParam("next") String next) {
    return Response.seeOther(URI.create(next)).build(); // expect-finding: java.open-redirect  covers: JAX-RS
  }
  Response temporary(@QueryParam("next") String next) {
    return Response.temporaryRedirect(URI.create(next)).build(); // expect-finding: java.open-redirect
  }
  Response located(@FormParam("next") String next) {
    return Response.status(302).location(URI.create(next)).build(); // expect-finding: java.open-redirect
  }
  // Hardened: constant targets; and an ordinary `location` setter is not a redirect.
  Response seeOtherFixed() {
    return Response.seeOther(URI.create("/home")).build();
  }
  Response locatedFixed(@QueryParam("next") String next) {
    return Response.status(302).location(URI.create("/home")).build();
  }
  void plainLocation(@QueryParam("city") String city, Address address) {
    address.location(city);
  }
}
