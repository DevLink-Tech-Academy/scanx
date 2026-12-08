import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String build(String p) { StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE n='"); StringBuilder a = sb; sb.append(p).append("'"); return a.toString(); }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(n)); return ""; }
}
