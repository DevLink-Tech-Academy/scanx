using System.DirectoryServices;

namespace Fixtures
{
    public class HostHeaderInjection
    {
        public void Reset()
        {
            string link;
            link = "https://" + Request.Url.Host + "/reset?t=abc";
            new System.Net.Mail.MailMessage("noreply@example.com", "u@example.com", "Reset", "Click " + link); // expect-finding: cs.host-header-injection covers: System.Net.Mail
        }

        // Hardened: configured base URL.
        public void ResetSafe(string baseUrl)
        {
            new System.Net.Mail.MailMessage("noreply@example.com", "u@example.com", "Reset", "Click " + baseUrl);
        }

        // Phase 2: MailKit / MimeKit bodies.
        public void ResetMimeKit(BodyBuilder bodyBuilder)
        {
            string link;
            link = "https://" + Request.Host + "/reset?t=abc";
            var builder = new BodyBuilder { HtmlBody = "<a href='" + link + "'>Reset</a>" }; // expect-finding: cs.host-header-injection covers: MailKit / MimeKit
            bodyBuilder.HtmlBody = "<a href='" + link + "'>Reset</a>"; // expect-finding: cs.host-header-injection covers: MailKit / MimeKit
            bodyBuilder.TextBody = "Reset: " + link; // expect-finding: cs.host-header-injection covers: MailKit / MimeKit
            var part = new TextPart("plain") { Text = "Reset: " + link }; // expect-finding: cs.host-header-injection covers: MailKit / MimeKit
        }

        // Hardened: configured base URL; an ordinary Text property of a non-mail object.
        public void ResetMimeKitSafe(BodyBuilder bodyBuilder, string baseUrl, Label label)
        {
            string link;
            link = "https://" + Request.Host + "/reset?t=abc";
            var builder = new BodyBuilder { HtmlBody = "<a href='" + baseUrl + "/reset'>Reset</a>" };
            bodyBuilder.HtmlBody = "Reset: " + baseUrl;
            var part = new TextPart("plain") { Text = "Reset: " + baseUrl };
            var lbl = new Label { Text = link };
            label.Text = link;
        }
    }
}
