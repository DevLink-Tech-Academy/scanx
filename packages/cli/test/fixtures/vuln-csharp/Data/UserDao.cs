// Data/UserDao.cs
using System.Data.SqlClient;

namespace VulnApp.Data
{
    public class UserDao : IUserDao
    {
        private SqlConnection conn;

        public void FindById(string id)
        {
            string q;
            q = "SELECT * FROM users WHERE id = '" + id + "'";
            var cmd = new SqlCommand(q, conn); // seeded: cs.sql-injection (via caller)
        }
    }
}
