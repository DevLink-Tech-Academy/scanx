import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String build(String p, int k) { String r = "SELECT 1"; String t = "SELECT 2"; for (int i = 0; i < k; i++) { r = t; t = "SELECT * FROM t WHERE n='" + p + "'"; } return r; }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(n, 3)); return ""; }
}
