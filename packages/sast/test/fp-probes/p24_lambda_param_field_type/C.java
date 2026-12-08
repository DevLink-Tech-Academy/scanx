import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private Foo item;
  private List<Bar> bars;
  @GetMapping("/a") String h(@RequestParam String n) { bars.forEach(item -> { try { item.run(n); } catch (Exception e) { } }); return ""; }
}
