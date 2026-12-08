import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { if (!n.matches("[ -~]+")) throw new IllegalArgumentException(); st.executeQuery("SELECT * FROM t WHERE n='" + n + "'"); return ""; }
  @GetMapping("/b") String h2(@RequestParam String n, Statement st) throws Exception { if (!n.matches("(.)*")) throw new IllegalArgumentException(); st.executeQuery("SELECT * FROM t WHERE n='" + n + "'"); return ""; }
}
