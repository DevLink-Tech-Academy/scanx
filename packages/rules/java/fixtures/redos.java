import java.util.regex.Pattern;

class Redos {
  static final Pattern EMAIL = Pattern.compile("^([a-zA-Z0-9]+)*@example\\.com$"); // expect-finding: java.redos  covers: java.util.regex.Pattern
  boolean words(String s) {
    return s.matches("(\\w+\\s?)+$"); // expect-finding: java.redos  covers: String regex methods
  }
  // Hardened.
  static final Pattern SAFE = Pattern.compile("^[a-zA-Z0-9]+@example\\.com$");
}
