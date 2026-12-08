import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String build(String p) { String[] parts = new String[2]; parts[0] = "SELECT * FROM t WHERE n='"; parts[1] = p; return String.join("", parts) + "'"; }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(n)); return ""; }
}
