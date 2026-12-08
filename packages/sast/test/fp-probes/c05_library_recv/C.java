import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private com.lib.Fmt fmt;
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(fmt.render(n)); return ""; }
}
