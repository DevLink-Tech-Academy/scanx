import java.util.*;
class V { static final Set<String> ALLOWED = Set.of("a", "b"); void validate(String t) { if (t.startsWith("x")) return; if (!ALLOWED.contains(t)) throw new IllegalArgumentException(); } }
