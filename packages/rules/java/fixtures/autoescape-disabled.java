import freemarker.template.Configuration;

class AutoEscape {
  void freemarker(Configuration cfg) {
    cfg.setAutoEscapingPolicy(Configuration.DISABLE_AUTO_ESCAPING_POLICY); // expect-finding: java.autoescape-disabled  covers: FreeMarker
  }
  PebbleEngine pebble() {
    return new PebbleEngine.Builder().autoEscaping(false).build(); // expect-finding: java.autoescape-disabled  covers: Pebble
  }
  // Hardened.
  void freemarkerSafe(Configuration cfg) {
    cfg.setAutoEscapingPolicy(Configuration.ENABLE_IF_DEFAULT_AUTO_ESCAPING_POLICY);
  }
}
