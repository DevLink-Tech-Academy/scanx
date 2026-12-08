import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private String q;
  String build(String p) { this.q = "SELECT * FROM t WHERE n='" + p + "'"; return this.q; }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(n)); return ""; }
}
