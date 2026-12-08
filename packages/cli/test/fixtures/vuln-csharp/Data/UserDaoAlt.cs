// Data/UserDaoAlt.cs — a second IUserDao implementation, identical
// vulnerable shape to Data/UserDao.cs, distinct file: this is the second
// flow-bearing FindById candidate that turns Data/UserDao.cs's cross-file
// link into a capped dispatch fan-out (metadata.dispatch.candidates === 3;
// see Data/IUserDao.cs's comment for the third, flow-less candidate).
using System.Data.SqlClient;

namespace VulnApp.Data
{
    public class UserDaoAlt : IUserDao
    {
        private SqlConnection conn;

        public void FindById(string id)
        {
            string q;
            q = "SELECT * FROM users WHERE id = '" + id + "'";
            var cmd = new SqlCommand(q, conn); // seeded: cs.sql-injection (via caller, fan-out)
        }
    }
}
