import java.io.StringReader;

class TemplateInjection {
  void freemarker(@RequestParam("t") String t, Configuration cfg) throws Exception {
    new Template("user", new StringReader(t), cfg); // expect-finding: java.template-injection  covers: FreeMarker
  }
  void velocity(@RequestParam("t") String t, VelocityContext ctx, java.io.Writer w) {
    Velocity.evaluate(ctx, w, "user", t); // expect-finding: java.template-injection  covers: Velocity
  }
  // Hardened: a template NAME from a fixed set, user data only in the model.
  void named(Configuration cfg) throws Exception {
    cfg.getTemplate("profile.ftl");
  }
  // Depth: Thymeleaf TemplateEngine (StringTemplateResolver: the "name" is the template text).
  String thymeleaf(@RequestParam("t") String t, org.thymeleaf.TemplateEngine templateEngine, org.thymeleaf.context.Context ctx) {
    return templateEngine.process("<p th:text=\"" + t + "\"></p>", ctx); // expect-finding: java.template-injection  covers: Thymeleaf
  }
  // Hardened: a fixed template name, user data only in the context.
  String thymeleafSafe(@RequestParam("t") String t, org.thymeleaf.TemplateEngine templateEngine, org.thymeleaf.context.Context ctx) {
    ctx.setVariable("t", t);
    return templateEngine.process("profile", ctx);
  }
  // Depth: Pebble with a StringLoader compiling request text.
  void pebble(@RequestParam("t") String t, com.mitchellbosecke.pebble.PebbleEngine pebbleEngine) {
    pebbleEngine.getLiteralTemplate(t); // expect-finding: java.template-injection  covers: Pebble
  }
  // getTemplate takes a template NAME for the default (file/classpath) loader, not
  // template text: a request-chosen name is not template injection.
  void pebbleByName(@RequestParam("t") String t, com.mitchellbosecke.pebble.PebbleEngine pebbleEngine) {
    pebbleEngine.getTemplate("pages/" + t);
  }
  // Hardened: a fixed template, user data only in the model.
  void pebbleSafe(@RequestParam("t") String t, com.mitchellbosecke.pebble.PebbleEngine pebbleEngine, java.io.Writer w) throws Exception {
    pebbleEngine.getTemplate("templates/profile.peb").evaluate(w, java.util.Map.of("t", t));
  }
}
