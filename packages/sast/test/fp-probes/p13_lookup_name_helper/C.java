import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private SqlHelper helper;
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery("SELECT * FROM t" + helper.findFilter(n)); return ""; }
}
