// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only helpers that map input to constants)
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
class IntervalDashboard {
  private final JdbcTemplate jdbcTemplate;
  IntervalDashboard(JdbcTemplate jdbcTemplate) { this.jdbcTemplate = jdbcTemplate; }

  // Hardened: the request value only SELECTS one of the helper's constants.
  @GetMapping("/dashboard")
  Object safe(@RequestParam(defaultValue = "24h") String range) {
    String interval = toInterval(range);
    String sql = "SELECT COUNT(*) FROM usage WHERE created_at >= NOW() - INTERVAL '%s'".formatted(interval);
    return jdbcTemplate.queryForMap(sql);
  }

  // The helper's default arm hands the request value back: still injectable.
  @GetMapping("/dashboard-leaky")
  Object leaky(@RequestParam(defaultValue = "24h") String range) {
    String interval = toIntervalOrSame(range);
    String sql = "SELECT COUNT(*) FROM usage WHERE created_at >= NOW() - INTERVAL '%s'".formatted(interval);
    return jdbcTemplate.queryForMap(sql); // expect-finding: java.sql-injection
  }

  private String toInterval(String timeRange) {
    if (timeRange == null) return "24 hours";
    return switch (timeRange.toLowerCase()) {
      case "1h" -> "1 hour";
      case "7d" -> "7 days";
      default -> "24 hours";
    };
  }

  private String toIntervalOrSame(String timeRange) {
    return switch (timeRange.toLowerCase()) {
      case "1h" -> "1 hour";
      default -> timeRange;
    };
  }
}
