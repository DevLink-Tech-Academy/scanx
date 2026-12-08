import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { QB qb = new QB(); String sql = qb.where(n).sql(); st.executeQuery(sql); return ""; }
}
