import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  @GetMapping("/a") String h(@RequestParam String n, boolean f) throws Exception { if (f) { Foo x = new Foo(); x.run(n); } else { Bar x = new Bar(); x.run(n); } return ""; }
}
