using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Fixtures
{
    public class HardcodedCredential
    {
        private const string ApiKey = "ak_live_12345678"; // expect-finding: cs.hardcoded-credential covers: string fields and locals

        public void Connect(Settings s)
        {
            var password = "Sup3rS3cret!"; // expect-finding: cs.hardcoded-credential covers: string fields and locals
            s.ClientSecret = "cs_9f8e7d6c5b4a"; // expect-finding: cs.hardcoded-credential covers: options properties
        }

        // Hardened.
        private readonly string secret = Environment.GetEnvironmentVariable("APP_SECRET");

        public void Db(DbContextOptionsBuilder optionsBuilder)
        {
            var c1 = new SqlConnection("Server=db01;Database=App;User Id=app;Password=Pr0dPa55w0rd;"); // expect-finding: cs.hardcoded-credential covers: connection strings
            var c2 = new Microsoft.Data.SqlClient.SqlConnection(@"Data Source=db01;Initial Catalog=App;uid=sa;pwd=S3cretSa!"); // expect-finding: cs.hardcoded-credential covers: connection strings
            optionsBuilder.UseSqlServer("Server=db01;Database=App;User Id=app;Password=Pr0dPa55w0rd;"); // expect-finding: cs.hardcoded-credential covers: connection strings
        }

        // Hardened: configuration, integrated security, empty / placeholder password.
        public void DbSafe(DbContextOptionsBuilder optionsBuilder, IConfiguration configuration, string cs)
        {
            var c1 = new SqlConnection(configuration.GetConnectionString("Default"));
            var c2 = new SqlConnection("Server=db01;Database=App;Integrated Security=true;");
            var c3 = new SqlConnection("Server=db01;Database=App;User Id=app;Password=;");
            var c4 = new SqlConnection("Server=db01;Database=App;User Id=app;Password={0};");
            optionsBuilder.UseSqlServer(cs);
            optionsBuilder.UseSqlServer("Server=(localdb)\\mssqllocaldb;Database=App;Trusted_Connection=True;");
        }
    }
    public class Placeholders
    {
        // Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
        // placeholder shape, plus "not supplied / provided / set") are not credentials.
        private const string DefaultApiKey = "notsupplied";
        private string smtpPassword = "not_provided";
        private const string ApiToken = "NOT_SET";
        private string adminPassword = "changeme";
        private string stripeApiKey = "your_api_key";
        private string appSecret = "<secret>";
        private string vaultToken = "${TOKEN}";
        private string jwtSecret = "xxxxxxxx";
        private string sessionSecret = "example-session-secret";
        private string ldapPassword = "%LDAP_PASSWORD%";
        // A real value that merely starts with a placeholder word still counts.
        private string backupPassword = "notsupplied42!"; // expect-finding: cs.hardcoded-credential
    }
    public class Settings { public string ClientSecret { get; set; } }
}
