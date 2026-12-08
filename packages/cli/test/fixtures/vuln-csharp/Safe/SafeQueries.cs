// Safe/SafeQueries.cs — silent
using System.Data.SqlClient;
using System.Diagnostics;

namespace VulnApp.Safe
{
    public class SafeQueries
    {
        public void Ok(SqlConnection conn, string id)
        {
            var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
            cmd.Parameters.AddWithValue("@id", id);
            Process.Start("notepad.exe");
        }
    }
}
