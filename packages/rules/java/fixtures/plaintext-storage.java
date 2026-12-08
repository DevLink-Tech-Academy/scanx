import android.content.SharedPreferences;

class PlaintextStorage {
  void save(SharedPreferences.Editor ed, String pw) {
    ed.putString("password", pw); // expect-finding: java.plaintext-storage  covers: Android SharedPreferences
  }
  // Not storage: an in-memory Bundle (Plan 14 review minor).
  void pass(android.os.Bundle bundle, String t) {
    bundle.putString("auth_token", t);
  }
  // Not storage either: the usual Bundle / Intent names (phase 0 review M7).
  void onSaveInstanceState(android.os.Bundle outState, String t) {
    outState.putString("auth_token", t);
  }
  void restore(android.os.Bundle savedInstanceState, android.os.Bundle args, android.content.Intent intent, String t) {
    savedInstanceState.putString("auth_token", t);
    args.putString("auth_token", t);
    android.os.Bundle extras = intent.getExtras();
    extras.putString("auth_token", t);
  }
  // Hardened: not a secret.
  void saveTheme(SharedPreferences.Editor ed, String theme) {
    ed.putString("theme", theme);
  }
}
