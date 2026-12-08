import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private B b;
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(b.fb(n, 2)); return ""; }
}
