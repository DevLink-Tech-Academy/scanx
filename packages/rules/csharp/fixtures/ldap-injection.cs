using System.DirectoryServices;

namespace Fixtures
{
    public class LdapInjection
    {
        public void Find(DirectorySearcher searcher)
        {
            string user;
            user = Request.QueryString["u"];
            searcher.Filter = "(uid=" + user + ")"; // expect-finding: cs.ldap-injection covers: System.DirectoryServices
        }

        public void Ctor()
        {
            string user;
            user = Request.QueryString["u"];
            new DirectorySearcher("(uid=" + user + ")"); // expect-finding: cs.ldap-injection covers: System.DirectoryServices
        }

        // System.DirectoryServices.Protocols: SearchRequest with a built filter.
        public void Protocols(LdapConnection conn)
        {
            string user = Request.QueryString["u"];
            var req = new SearchRequest("dc=example,dc=com", "(uid=" + user + ")", SearchScope.Subtree, "cn"); // expect-finding: cs.ldap-injection covers: System.DirectoryServices.Protocols
            conn.SendRequest(req);
        }

        // Hardened: a constant Protocols filter; an unrelated (search-index) SearchRequest type.
        public void ProtocolsSafe(LdapConnection conn)
        {
            string user = Request.QueryString["u"];
            var req = new SearchRequest("dc=example,dc=com", "(objectClass=user)", SearchScope.Subtree);
            var es = new SearchRequest("users-index", user);
            conn.SendRequest(req);
        }

        // Novell.Directory.Ldap: conn.Search(base, scope, filter, ...).
        public void Novell(Novell.Directory.Ldap.LdapConnection conn)
        {
            string user = Request.Form["u"];
            conn.Search("dc=example,dc=com", LdapConnection.ScopeSub, "(uid=" + user + ")", null, false); // expect-finding: cs.ldap-injection covers: Novell.Directory.Ldap
        }

        // Hardened: constant Novell filter; an unrelated three-argument Search.
        public void NovellSafe(Novell.Directory.Ldap.LdapConnection conn, ProductCatalog catalog)
        {
            string user = Request.Form["u"];
            conn.Search("dc=example,dc=com", LdapConnection.ScopeSub, "(objectClass=user)", null, false);
            catalog.Search("products", 10, user);
        }

        // Hardened: the value goes through the project's own LDAP escaper (BI LdapService, phase 1 live delta).
        public void ProjectEscaper(LdapConnection conn)
        {
            string user = Request.Form["u"];
            var v = EscapeLdapFilterValue(user);
            var req = new SearchRequest("dc=example,dc=com", "(uid=" + v + ")", SearchScope.Subtree);
            conn.SendRequest(req);
        }

        // Hardened: constant filter.
        public void Fixed(DirectorySearcher searcher)
        {
            searcher.Filter = "(objectClass=user)";
        }
    }
}
