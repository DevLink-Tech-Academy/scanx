// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate (adjudicates only its own route rule)
@RestController
class Login {
  @PostMapping("/login") // expect-finding: java.user-enumeration  covers: Spring MVC
  public String login(String user) { return user == null ? "User does not exist" : "Wrong password"; }

  @PostMapping("/signin")
  public String signin(String user) { return "Invalid username or password"; }
}
