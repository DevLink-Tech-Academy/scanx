import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private V v;
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { v.validate(n); st.executeQuery("SELECT * FROM t ORDER BY " + n); return ""; }
}
