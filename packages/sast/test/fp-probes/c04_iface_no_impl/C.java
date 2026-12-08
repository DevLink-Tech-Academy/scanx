import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private Render r;
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(r.render(n)); return ""; }
}
