using System;
using Microsoft.AspNetCore.Http;

namespace Fixtures
{
    public class AutoescapeDisabled
    {
        public object Render(string userBio)
        {
            return new Microsoft.AspNetCore.Html.HtmlString(userBio); // expect-finding: cs.autoescape-disabled covers: HtmlString
        }

        public object RenderMvc5(string userBio)
        {
            return MvcHtmlString.Create(userBio); // expect-finding: cs.autoescape-disabled covers: MvcHtmlString
        }

        // Hardened: constant markup.
        public object RenderSafe()
        {
            return new Microsoft.AspNetCore.Html.HtmlString("<br/>");
        }
    }
}
