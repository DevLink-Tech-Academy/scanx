import freemarker.template.Configuration
import freemarker.template.Template
import java.io.StringReader
import javax.servlet.http.HttpServletRequest

class TemplateInjection {
    fun render(request: HttpServletRequest, cfg: Configuration): Template {
        val body = request.getParameter("tpl")
        return Template("t", StringReader(body), cfg) // expect-finding: kt.template-injection covers: FreeMarker
    }

    // Hardened: constant template text; user data is a model variable.
    fun renderSafe(cfg: Configuration): Template {
        return Template("t", StringReader("Hello \${name}"), cfg)
    }

    // Depth: Velocity inline evaluation.
    fun velocity(request: HttpServletRequest, ctx: VelocityContext, w: java.io.StringWriter) {
        val body = request.getParameter("tpl")
        Velocity.evaluate(ctx, w, "t", body) // expect-finding: kt.template-injection covers: Velocity
    }

    // Hardened: constant template text.
    fun velocitySafe(ctx: VelocityContext, w: java.io.StringWriter) {
        Velocity.evaluate(ctx, w, "t", "Hello \$name")
    }
}

// Depth phase 1: Thymeleaf with a StringTemplateResolver (the template name IS the template text).
class KtThymeleaf {
    fun render(request: HttpServletRequest, templateEngine: TemplateEngine): String {
        templateEngine.setTemplateResolver(StringTemplateResolver())
        val body = request.getParameter("tpl")
        return templateEngine.process("<p>" + body + "</p>", Context()) // expect-finding: kt.template-injection covers: Thymeleaf
    }

    // Hardened: constant template text; user data is a context variable.
    fun renderSafe(request: HttpServletRequest, templateEngine: TemplateEngine): String {
        templateEngine.setTemplateResolver(StringTemplateResolver())
        val ctx = Context()
        ctx.setVariable("name", request.getParameter("name"))
        return templateEngine.process("<p th:text=\"\${name}\"></p>", ctx)
    }
}
