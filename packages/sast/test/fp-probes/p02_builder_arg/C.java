import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  void addWhere(StringBuilder sb, String p) { sb.append(" WHERE n='").append(p).append("'"); }
  String build(String p) { StringBuilder sb = new StringBuilder("SELECT * FROM t"); addWhere(sb, p); return sb.toString(); }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(n)); return ""; }
}
