import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  static final Set<String> ALLOWED = Set.of("a", "b");
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { if (!ALLOWED.contains(n)) throw new IllegalArgumentException(); st.executeQuery("SELECT * FROM t ORDER BY " + n); return ""; }
}
