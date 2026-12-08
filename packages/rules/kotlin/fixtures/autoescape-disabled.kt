import freemarker.template.Configuration

class AutoEscape {
    fun freemarker(cfg: Configuration) {
        cfg.setAutoEscapingPolicy(Configuration.DISABLE_AUTO_ESCAPING_POLICY) // expect-finding: kt.autoescape-disabled covers: FreeMarker
    }

    fun freemarkerProperty(cfg: Configuration) {
        cfg.autoEscapingPolicy = Configuration.DISABLE_AUTO_ESCAPING_POLICY // expect-finding: kt.autoescape-disabled covers: FreeMarker
    }

    // Hardened.
    fun freemarkerSafe(cfg: Configuration) {
        cfg.autoEscapingPolicy = Configuration.ENABLE_IF_DEFAULT_AUTO_ESCAPING_POLICY
    }
}
