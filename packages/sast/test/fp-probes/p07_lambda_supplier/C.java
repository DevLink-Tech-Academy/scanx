import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String build(String p) { java.util.function.Supplier<String> s = () -> "SELECT * FROM t WHERE n='" + p + "'"; return s.get(); }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(n)); return ""; }
}
