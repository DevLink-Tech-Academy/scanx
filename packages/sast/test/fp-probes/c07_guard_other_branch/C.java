import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  static final Set<String> ALLOWED = Set.of("a", "b");
  @GetMapping("/a") String h(@RequestParam String n, boolean f, Statement st) throws Exception { if (f) { if (!ALLOWED.contains(n)) throw new IllegalArgumentException(); } st.executeQuery("SELECT * FROM t ORDER BY " + n); return ""; }
  @GetMapping("/b") String h2(@RequestParam String n, Statement st) throws Exception { st.executeQuery("SELECT * FROM t ORDER BY " + n); if (!ALLOWED.contains(n)) throw new IllegalArgumentException(); return ""; }
  @GetMapping("/c") String h3(@RequestParam String n, Statement st) throws Exception { if (!ALLOWED.contains(n)) System.out.println("bad"); st.executeQuery("SELECT * FROM t ORDER BY " + n); return ""; }
  @GetMapping("/d") String h4(@RequestParam String n, Statement st) throws Exception { if (!ALLOWED.contains(n.substring(0, 1))) throw new IllegalArgumentException(); st.executeQuery("SELECT * FROM t ORDER BY " + n); return ""; }
}
