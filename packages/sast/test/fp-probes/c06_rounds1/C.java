import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String f3(String p) { return "SELECT * FROM t WHERE n='" + p + "'"; }
  String f2(String p) { return f3(p); }
  String f1(String p) { return f2(p); }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(f1(n)); return ""; }
}
