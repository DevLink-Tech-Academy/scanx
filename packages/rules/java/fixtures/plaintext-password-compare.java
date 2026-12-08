class PlaintextPasswordCompare {
  boolean login(User u, String input) {
    return u.getPassword().equals(input); // expect-finding: java.plaintext-password-compare  covers: String.equals
  }
  boolean login2(User u, String input) {
    return input.equals(u.getPassword()); // expect-finding: java.plaintext-password-compare
  }
  // Hardened: hash verification.
  boolean confirm(Form f) {
    return f.getMatchingPassword().equals(f.getPassword()); // a confirm-password check
  }
  boolean loginSafe(User u, String input, Encoder enc) {
    return enc.matches(input, u.getPasswordHash());
  }
}
class User { String getPassword() { return null; } String getPasswordHash() { return null; } }
interface Encoder { boolean matches(String a, String b); }
class Form { String getPassword() { return null; } String getMatchingPassword() { return null; } }
