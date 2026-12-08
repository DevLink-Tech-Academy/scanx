import java.sql.Statement;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
class C {

  String f1(String p) { return String.format("SELECT * FROM t WHERE n='%s'", p); }
  String f2(String p) { return "SELECT * FROM t WHERE n='".concat(p); }
  String f3(String p) { return java.util.stream.Stream.of(p).map(x -> "SELECT * FROM t WHERE n='" + x + "'").collect(java.util.stream.Collectors.joining()); }
  String f4(String p) { return Optional.ofNullable(p).map(x -> "SELECT * FROM t WHERE n='" + x).orElse(""); }
  String f5(String p, boolean b) { return b ? "SELECT 1" : "SELECT * FROM t WHERE n='" + p; }
  String f6(String p) { try { return "SELECT * FROM t WHERE n='" + p; } finally { System.out.println("x"); } }
  String f7(String p, int d) { if (d == 0) return "SELECT * FROM t WHERE n='" + p; return f7(p, d - 1); }
  String f8(String p) { List<String> l = new ArrayList<>(); l.add(p); return "SELECT * FROM t WHERE n='" + l.get(0); }
  @GetMapping("/a") String h(@RequestParam String n, Statement st) throws Exception {
    st.executeQuery(f1(n));
    st.executeQuery(f2(n));
    st.executeQuery(f3(n));
    st.executeQuery(f4(n));
    st.executeQuery(f5(n, false));
    st.executeQuery(f6(n));
    st.executeQuery(f7(n, 2));
    st.executeQuery(f8(n));
    return ""; }
}
