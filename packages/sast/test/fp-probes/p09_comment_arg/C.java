import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String build(String p) { return "SELECT * FROM t WHERE n='" + p + "'"; }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(build(/* name */ n)); return ""; }
}
