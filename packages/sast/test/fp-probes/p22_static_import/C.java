import static u.SqlUtil.runQuery;
import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { runQuery(st, n); return ""; }
}
