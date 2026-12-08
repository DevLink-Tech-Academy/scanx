import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private BaseDao dao = new UserDao();
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception { st.executeQuery(dao.find(n)); return ""; }
}
