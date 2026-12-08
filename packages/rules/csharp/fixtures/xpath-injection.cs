using System.DirectoryServices;

namespace Fixtures
{
    public class XPathInjection
    {
        public void Lookup(System.Xml.XmlDocument doc)
        {
            string name;
            name = Request.QueryString["n"];
            doc.SelectNodes("//user[name='" + name + "']"); // expect-finding: cs.xpath-injection covers: XmlDocument
        }

        public object Navigate(System.Xml.XPath.XPathNavigator nav)
        {
            string name;
            name = Request.QueryString["n"];
            return nav.Evaluate("count(//user[name='" + name + "'])"); // expect-finding: cs.xpath-injection covers: XPathNavigator
        }

        // LINQ to XML XPath extensions (System.Xml.XPath.Extensions).
        public object Linq(System.Xml.Linq.XDocument xdoc, System.Xml.Linq.XElement root)
        {
            string name = Request.QueryString["n"];
            xdoc.XPathSelectElements("//user[name='" + name + "']"); // expect-finding: cs.xpath-injection covers: LINQ to XML XPath
            root.XPathSelectElement($"user[@id='{name}']"); // expect-finding: cs.xpath-injection covers: LINQ to XML XPath
            return xdoc.XPathEvaluate("count(//user[name='" + name + "'])"); // expect-finding: cs.xpath-injection covers: LINQ to XML XPath
        }

        // Hardened: constant LINQ to XML expression; the request value is compared in LINQ.
        public object LinqSafe(System.Xml.Linq.XDocument xdoc)
        {
            string name = Request.QueryString["n"];
            return xdoc.XPathSelectElements("//user").Where(e => (string)e.Element("name") == name);
        }

        // Hardened: constant expression.
        public void Fixed(System.Xml.XmlDocument doc)
        {
            doc.SelectNodes("//user");
        }
    }
}
