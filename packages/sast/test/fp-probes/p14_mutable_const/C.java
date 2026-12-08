import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  static final Map<String, String> CACHE = new java.util.concurrent.ConcurrentHashMap<>();
  @PostMapping("/r") String reg(@RequestParam String n) { CACHE.put(n, "x"); return ""; }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { if (!CACHE.containsKey(n)) throw new IllegalArgumentException(); st.executeQuery("SELECT * FROM t WHERE n='" + n + "'"); return ""; }
}
