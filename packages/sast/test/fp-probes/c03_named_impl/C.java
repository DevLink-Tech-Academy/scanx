import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private Runner runner;
  @GetMapping("/a") String h(@RequestParam String n) { runner.run(n); return ""; }
}
