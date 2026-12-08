import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String join(String... ps) { return String.join("", ps); }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(join("SELECT * FROM t WHERE n='", n, "'")); return ""; }
}
