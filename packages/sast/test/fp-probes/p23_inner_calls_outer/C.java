import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  void sinkIt(Statement st, String s) throws Exception { st.executeQuery("SELECT * FROM t WHERE n='" + s + "'"); }
  class Inner { void go(Statement st, String n) throws Exception { sinkIt(st, n); } }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { new Inner().go(st, n); return ""; }
}
