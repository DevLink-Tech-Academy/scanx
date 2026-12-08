import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  private UrlCheck checker;
  @GetMapping("/a") String h(@RequestParam String url, org.springframework.web.client.RestTemplate restTemplate) throws Exception { checker.check(url); return restTemplate.getForObject(url, String.class); }
}
