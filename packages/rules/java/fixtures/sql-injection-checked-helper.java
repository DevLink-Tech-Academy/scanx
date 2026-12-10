// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only helpers that return what they checked)
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
class CheckedIntervalDashboard {
  private static final Map<String, String> INTERVAL_ALLOWLIST = Map.of("1h", "1 hour", "7d", "7 days");
  private static final Set<String> SORT_COLUMNS = Set.of("name", "created_at");
  private final JdbcTemplate jdbcTemplate;
  CheckedIntervalDashboard(JdbcTemplate jdbcTemplate) { this.jdbcTemplate = jdbcTemplate; }

  // Hardened: the helper returns a constant, or the value after a full-match check of fixed words.
  @GetMapping("/usage")
  Object usage(@RequestParam(defaultValue = "24h") String range) {
    String sql = "SELECT COUNT(*) FROM usage WHERE created_at >= NOW() - INTERVAL '%s'".formatted(sanitizeInterval(range));
    return jdbcTemplate.queryForMap(sql);
  }

  // Hardened: the helper returns the value only when a constant set holds it.
  @GetMapping("/usage-sorted")
  Object sorted(@RequestParam(defaultValue = "name") String sort) {
    return jdbcTemplate.queryForList("SELECT * FROM usage ORDER BY " + sortColumn(sort));
  }

  // The pattern admits any text around the word: still injectable.
  @GetMapping("/usage-loose")
  Object loose(@RequestParam String sort) {
    return jdbcTemplate.queryForList("SELECT * FROM usage ORDER BY " + looseColumn(sort)); // expect-finding: java.sql-injection
  }

  // Letters of the caller's choosing beside white space spell SQL of their own (`1 or 1`).
  @GetMapping("/usage-words")
  Object words(@RequestParam String filter) {
    return jdbcTemplate.queryForList("SELECT * FROM usage WHERE n = " + wordsOnly(filter)); // expect-finding: java.sql-injection
  }

  private static String sanitizeInterval(String interval) {
    String key = interval.trim().toLowerCase();
    String safe = INTERVAL_ALLOWLIST.get(key);
    if (safe != null) return safe;
    if (key.matches("^\\d{1,4}\\s*(hours?|days?|minutes?)$")) return key;
    return "24 hours";
  }

  private static String sortColumn(String sort) {
    if (!SORT_COLUMNS.contains(sort)) return "name";
    return sort;
  }

  private static String looseColumn(String sort) {
    if (sort.matches(".*name.*")) return sort;
    return "name";
  }

  private static String wordsOnly(String filter) {
    if (filter.matches("[a-z0-9\\s]+")) return filter;
    return "0";
  }
}
