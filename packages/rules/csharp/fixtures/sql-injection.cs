using System.Data.SqlClient;

namespace Fixtures
{
    class SqlInjection
    {
        // Vulnerable: user-controlled data is concatenated directly into the
        // SqlCommand constructor's command text.
        void Vulnerable(SqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            string q;
            q = "SELECT * FROM users WHERE id = " + id;
            new SqlCommand(q, conn); // expect-finding: cs.sql-injection covers: ADO.NET SqlClient
        }

        // Vulnerable: the same user-controlled value reaches SqlCommand
        // through a string interpolation instead of concatenation.
        void VulnerableInterpolated(SqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            string q;
            q = $"SELECT * FROM users WHERE id = {id}";
            new SqlCommand(q, conn); // expect-finding: cs.sql-injection
        }

        // Vulnerable: the command text is assigned onto an existing
        // SqlCommand's CommandText property instead of passed to its
        // constructor.
        void VulnerableCommandText(SqlCommand cmd)
        {
            string id;
            id = Request.Form["id"];
            string q;
            q = "SELECT * FROM users WHERE id = " + id;
            cmd.CommandText = q; // expect-finding: cs.sql-injection covers: ADO.NET SqlClient
        }

        // Vulnerable: the user-controlled value is carried by a `var`-declared
        // local (declaration WITH initializer) rather than a declare-then-assign
        // pair — the hop tree-sitter-c-sharp gives no field for, and which the
        // ChildSelector retrofit makes visible.
        void VulnerableVar(SqlConnection conn)
        {
            var id = Request.QueryString["id"];
            var q = "SELECT * FROM users WHERE id = " + id;
            new SqlCommand(q, conn); // expect-finding: cs.sql-injection
        }

        // Vulnerable through the SINGLE-ARGUMENT SqlCommand overload (no
        // connection argument). This shape used to need its own exact-arity
        // sink clause, because C# wraps each argument in an `argument` node
        // and a pattern's `...` consumed exactly one of them; the clause was
        // dropped once `...` became uniformly "zero or more remaining
        // arguments" (see csharp.ts's argWrapperTypes), so this line is what
        // pins that `new SqlCommand($DATA, ...)` really does subsume it.
        void VulnerableSingleArgument()
        {
            var id = Request.QueryString["id"];
            var q = "SELECT * FROM users WHERE id = " + id;
            new SqlCommand(q); // expect-finding: cs.sql-injection
        }

        // Hardened: the command text is a fixed literal and the
        // user-controlled value travels as a bound parameter.
        void Safe(SqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
            cmd.Parameters.AddWithValue("@id", id);
        }

        // Vulnerable: the WebForms shape of the real WebGoat.NET SQLInjection
        // lesson flow (Content/SQLInjection.aspx.cs's txtName.Text ->
        // App_Code/DB/SqliteDbProvider.cs's GetEmailByName) — a code-behind
        // textbox's `.Text` property read, declare-then-assign, concatenated
        // into a SQLiteDataAdapter's command-text constructor argument.
        void VulnerableWebFormsSqlite(SQLiteConnection conn)
        {
            string name;
            name = txtName.Text;
            string sql;
            sql = "SELECT * FROM users WHERE name = '" + name + "'";
            new SQLiteDataAdapter(sql, conn); // expect-finding: cs.sql-injection covers: SQLite
        }

        // Hardened counterpart: the same WebForms `.Text` source, but the
        // command text is a fixed literal with the user-controlled value
        // bound as a parameter instead of concatenated — must stay silent.
        void SafeWebFormsSqlite(SQLiteConnection conn)
        {
            string name;
            name = txtName.Text;
            var da = new SQLiteDataAdapter("SELECT * FROM users WHERE name = @name", conn);
            da.SelectCommand.Parameters.AddWithValue("@name", name);
        }

        // Vulnerable: the same Request.QueryString source reaching the other
        // new provider sink, MySqlCommand, instead of SqlCommand.
        void VulnerableMySql(MySqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            string q;
            q = "SELECT * FROM users WHERE id = " + id;
            new MySqlCommand(q, conn); // expect-finding: cs.sql-injection covers: MySQL
        }

        // Plan 7 Task 3: the provider sinks WebGoat.NET's sibling implementations use.
        void VulnerableMySqlAdapter(MySqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            new MySqlDataAdapter("SELECT * FROM users WHERE id = " + id, conn); // expect-finding: cs.sql-injection covers: MySQL
        }

        void VulnerableSqliteCommand(SQLiteConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            new SQLiteCommand("SELECT * FROM users WHERE id = " + id, conn); // expect-finding: cs.sql-injection covers: SQLite
        }

        void VulnerableSqlAdapter(SqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            new SqlDataAdapter("SELECT * FROM users WHERE id = " + id, conn); // expect-finding: cs.sql-injection covers: ADO.NET SqlClient
        }

        void VulnerableNpgsql(NpgsqlConnection conn)
        {
            string id;
            id = Request.QueryString["id"];
            new NpgsqlCommand("SELECT * FROM users WHERE id = " + id, conn); // expect-finding: cs.sql-injection covers: Npgsql
        }

        void VulnerableEfRaw(AppDbContext ctx)
        {
            string id;
            id = Request.QueryString["id"];
            ctx.Database.ExecuteSqlRaw("DELETE FROM users WHERE id = " + id); // expect-finding: cs.sql-injection covers: EF Core
        }

        void VulnerableEfFromSql(AppDbContext ctx)
        {
            string id;
            id = Request.QueryString["id"];
            ctx.Users.FromSqlRaw("SELECT * FROM users WHERE id = " + id); // expect-finding: cs.sql-injection covers: EF Core
        }

        // Hardened: EF interpolated API with a constant template.
        void SafeEf(AppDbContext ctx)
        {
            ctx.Database.ExecuteSqlRaw("DELETE FROM users WHERE id = {0}", 1);
        }

        // Dapper extension methods on IDbConnection with a built SQL string.
        async Task VulnerableDapper(IDbConnection conn)
        {
            string name = Request.QueryString["name"];
            var sql = "SELECT * FROM users WHERE name = '" + name + "'";
            conn.Query<User>(sql); // expect-finding: cs.sql-injection covers: Dapper
            await conn.QueryAsync<User>(sql); // expect-finding: cs.sql-injection covers: Dapper
            conn.QueryFirstOrDefault<User>(sql); // expect-finding: cs.sql-injection covers: Dapper
            conn.Execute("DELETE FROM users WHERE name = '" + name + "'"); // expect-finding: cs.sql-injection covers: Dapper
            await conn.ExecuteAsync($"UPDATE users SET seen = 1 WHERE name = '{name}'"); // expect-finding: cs.sql-injection covers: Dapper
            conn.ExecuteScalar<int>("SELECT COUNT(*) FROM users WHERE name = '" + name + "'"); // expect-finding: cs.sql-injection covers: Dapper
        }

        // Hardened: Dapper with a constant SQL string and bound parameters.
        async Task SafeDapper(IDbConnection connection)
        {
            string name = Request.QueryString["name"];
            connection.Query<User>("SELECT * FROM users WHERE name = @name", new { name });
            await connection.ExecuteAsync("UPDATE users SET seen = 1 WHERE name = @name", new { name });
            var results = searchService.Query(name);
            _context.Database.GetDbConnection().Query<User>("SELECT * FROM users WHERE name = @name", new { name });
        }

        // Dapper on the EF Core context's connection.
        void VulnerableDapperEf(AppDbContext _context)
        {
            string name = Request.QueryString["name"];
            var built = "SELECT * FROM users WHERE name = '" + name + "'";
            _context.Database.GetDbConnection().Query<User>(built); // expect-finding: cs.sql-injection
        }
    }
}
