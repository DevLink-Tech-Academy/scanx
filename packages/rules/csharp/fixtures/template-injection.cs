namespace Fixtures
{
    public class TemplateInjection
    {
        public string Razor()
        {
            string tpl;
            tpl = Request.Form["tpl"];
            return Engine.Razor.RunCompile(tpl, "key"); // expect-finding: cs.template-injection covers: RazorEngine
        }

        // Hardened: fixed template.
        public string Fixed()
        {
            return Engine.Razor.RunCompile("<p>@Model.Name</p>", "key");
        }

        public async Task<string> RazorLight(RazorLightEngine engine)
        {
            string tpl = Request.Form["tpl"];
            return await engine.CompileRenderStringAsync("key", tpl, new { Name = "x" }); // expect-finding: cs.template-injection covers: RazorLight
        }

        // Hardened: a fixed RazorLight template; request data only in the model.
        public async Task<string> RazorLightSafe(RazorLightEngine engine)
        {
            string name = Request.Form["name"];
            return await engine.CompileRenderStringAsync("key", "<p>@Model.Name</p>", new { Name = name });
        }

        public string Scriban()
        {
            string text = Request.Form["tpl"];
            var t1 = Scriban.Template.Parse(text); // expect-finding: cs.template-injection covers: Scriban
            var t2 = Template.ParseLiquid("Hi " + text); // expect-finding: cs.template-injection covers: Scriban
            return t1.Render();
        }

        public string DotLiquid()
        {
            string text = Request.QueryString["tpl"];
            var t = Template.Parse(text); // expect-finding: cs.template-injection covers: DotLiquid
            return t.Render();
        }

        // Hardened: Scriban / DotLiquid with a fixed template; request data as a variable.
        public string LiquidSafe()
        {
            string name = Request.QueryString["name"];
            return Template.Parse("Hello {{ name }}").Render(new { name });
        }

        public string Handlebars()
        {
            string text = Request.Form["tpl"];
            var render = HandlebarsDotNet.Handlebars.Compile(text); // expect-finding: cs.template-injection covers: Handlebars.Net
            var render2 = Handlebars.Compile("<b>" + text + "</b>"); // expect-finding: cs.template-injection covers: Handlebars.Net
            return render(new { });
        }

        // Hardened: a fixed Handlebars template; request data as the context.
        public string HandlebarsSafe()
        {
            string name = Request.Form["name"];
            var render = Handlebars.Compile("<b>{{name}}</b>");
            return render(new { name });
        }

        public string Fluid()
        {
            string text = Request.Form["tpl"];
            // TryParse needs a receiver named for Fluid (a bare `parser` is any parser: review M7).
            var fluidParser = new FluidParser();
            fluidParser.TryParse(text, out var template, out var error); // expect-finding: cs.template-injection covers: Fluid
            var t2 = new FluidParser().Parse("<p>" + text + "</p>"); // expect-finding: cs.template-injection covers: Fluid
            return template.Render(new TemplateContext());
        }

        // Hardened: a fixed Fluid template; unrelated parsers take request data.
        public string FluidSafe(JsonParser jsonParser)
        {
            string text = Request.Form["tpl"];
            var parser = new FluidParser();
            parser.TryParse("Hello {{ name }}", out var template, out var error);
            int.TryParse(text, out var n);
            var doc = jsonParser.Parse(text);
            return template.Render(new TemplateContext(new { name = text }));
        }

        // Hardened: a project's own parser field with a TryParse(text, out result, out error) API.
        public bool CommandParse(ICommandParser _parser)
        {
            string text = Request.Form["cmd"];
            return _parser.TryParse(text, out var command, out var error);
        }
    }
}
