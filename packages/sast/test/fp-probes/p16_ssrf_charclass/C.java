import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  @GetMapping("/a") String h(@RequestParam String url, org.springframework.web.client.RestTemplate restTemplate) { if (!url.matches("[a-zA-Z0-9:/._-]+")) throw new IllegalArgumentException(); return restTemplate.getForObject(url, String.class); }
}
