using System.Data.SqlClient;

// Shared source set (Plan 7 Task 2): each source feeds the same sql sink.
namespace Fixtures
{
    public class Sources
    {
        public void FromCookie(SqlConnection conn)
        {
            string v;
            v = Request.Cookies["sid"];
            new SqlCommand("SELECT * FROM t WHERE s = " + v, conn); // expect-finding: cs.sql-injection
        }

        public void FromHeader(SqlConnection conn)
        {
            string v;
            v = Request.Headers["X-Tenant"];
            new SqlCommand("SELECT * FROM t WHERE h = " + v, conn); // expect-finding: cs.sql-injection
        }

        public void FromCoreQuery(SqlConnection conn)
        {
            string v;
            v = Request.Query["q"];
            new SqlCommand("SELECT * FROM t WHERE q = " + v, conn); // expect-finding: cs.sql-injection
        }

        // Hardened: constant query.
        public void Constant(SqlConnection conn)
        {
            new SqlCommand("SELECT 1", conn);
        }
    }
}
