using System.Web;

namespace Fixtures
{
    public class Xss
    {
        public void Reflect()
        {
            string name;
            name = Request.QueryString["name"];
            Response.Write("<h1>" + name + "</h1>"); // expect-finding: cs.xss covers: System.Web HttpResponse
        }

        public object RawHelper()
        {
            string bio;
            bio = Request.Form["bio"];
            return new HtmlString(bio); // expect-finding: cs.xss expect-finding: cs.autoescape-disabled covers: HtmlString
        }

        public object RawView(IHtmlHelper Html)
        {
            string bio;
            bio = Request.Form["bio"];
            return Html.Raw(bio); // expect-finding: cs.xss covers: Html.Raw
        }

        public void Control(System.Web.UI.HtmlControls.HtmlGenericControl div)
        {
            string name;
            name = Request.QueryString["name"];
            div.InnerHtml = name; // expect-finding: cs.xss covers: WebForms InnerHtml
        }

        // Hardened: encoded.
        public void Encoded()
        {
            string name;
            name = Request.QueryString["name"];
            Response.Write(HttpUtility.HtmlEncode(name));
        }

        // Phase 2: ASP.NET Core HttpResponse / result helpers.
        public async Task CoreWrite(HttpContext context)
        {
            string name;
            name = Request.Query["name"];
            await context.Response.WriteAsync("<h1>" + name + "</h1>"); // expect-finding: cs.xss covers: ASP.NET Core HttpResponse
        }

        public IResult CoreResultsContent()
        {
            string name;
            name = Request.Query["name"];
            return Results.Content("<h1>" + name + "</h1>", "text/html"); // expect-finding: cs.xss covers: ASP.NET Core HttpResponse
        }

        public IActionResult CoreContent()
        {
            string name;
            name = Request.Query["name"];
            return Content("<h1>" + name + "</h1>", "text/html; charset=utf-8"); // expect-finding: cs.xss covers: ASP.NET Core HttpResponse
        }

        // Hardened: encoded, a non-HTML content type, or an ordinary stream writer.
        public async Task CoreWriteSafe(HttpContext context, System.IO.StreamWriter writer)
        {
            string name;
            name = Request.Query["name"];
            await context.Response.WriteAsync(HtmlEncoder.Default.Encode(name));
            await writer.WriteAsync(name);
        }

        public async Task CoreWriteJson(HttpContext context)
        {
            string name;
            name = Request.Query["name"];
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(JsonSerializer.Serialize(new { name }));
        }

        public IResult CoreContentSafe()
        {
            string name;
            name = Request.Query["name"];
            Content(name, "text/plain");
            return Results.Content(name, "application/json");
        }

        // Phase 2: Blazor MarkupString.
        public object BlazorCast()
        {
            string bio;
            bio = Request.Query["bio"];
            return (MarkupString)bio; // expect-finding: cs.xss covers: Blazor MarkupString
        }

        public object BlazorNew()
        {
            string bio;
            bio = Request.Query["bio"];
            return new MarkupString(bio); // expect-finding: cs.xss covers: Blazor MarkupString
        }

        // Hardened: constant markup; a plain string cast.
        public object BlazorSafe()
        {
            string bio;
            bio = Request.Query["bio"];
            object o = (string)bio;
            return new MarkupString("<b>fixed</b>");
        }
    }
}
