using System;

namespace Fixtures
{
    public class SensitiveLog
    {
        public void Login(ILogger logger)
        {
            string pwd;
            pwd = Request.Form["password"];
            logger.LogInformation("login " + pwd); // expect-finding: cs.sensitive-log covers: Microsoft.Extensions.Logging
        }

        public void LoginSerilog()
        {
            string pwd;
            pwd = Request.Form["password"];
            Log.Information("login " + pwd); // expect-finding: cs.sensitive-log covers: Serilog
            Console.WriteLine("login " + pwd); // expect-finding: cs.sensitive-log covers: System.Console
        }

        // Hardened: non-sensitive field.
        public void LoginSafe(ILogger logger)
        {
            string user;
            user = Request.Form["user"];
            logger.LogInformation("login " + user);
        }

        // Plan 12 Task 12: a property named like a secret reaches a log; masked is fine.
        public void Audit(User user, ILogger<LoginController> logger)
        {
            logger.LogInformation("user {Email} hash {Hash}", user.Email, user.PasswordHash); // expect-finding: cs.sensitive-log covers: Microsoft.Extensions.Logging
            logger.LogInformation("card {Card}", Mask(user.CardNumber));
        }

        // Plan 13: the password taints the mail object, not its other fields.
        public void Welcome(User add, ILogger<LoginController> logger)
        {
            var mail = new MailRequest { To = add.Email, Body = "Your password: " + add.Password };
            logger.LogInformation("Mail sent to {To}", mail.To);
            logger.LogInformation("Mail {Mail}", mail); // expect-finding: cs.sensitive-log covers: Microsoft.Extensions.Logging
        }

        // Phase 3: NLog Info / Warn / Trace and log4net Info / Warn / InfoFormat.
        private static readonly NLog.Logger logger = NLog.LogManager.GetCurrentClassLogger();
        private static readonly log4net.ILog log = log4net.LogManager.GetLogger(typeof(SensitiveLog));

        public void LoginNLog(User user)
        {
            logger.Info("login " + user.Password); // expect-finding: cs.sensitive-log covers: NLog
            logger.Warn("token {0}", user.Token); // expect-finding: cs.sensitive-log covers: NLog
            _logger.Trace("secret " + user.Secret); // expect-finding: cs.sensitive-log covers: NLog
        }

        public void LoginLog4Net(User user)
        {
            string pwd;
            pwd = Request.Form["password"];
            log.Info("login " + pwd); // expect-finding: cs.sensitive-log covers: log4net
            log.Warn("key " + user.ApiKey); // expect-finding: cs.sensitive-log covers: log4net
            log.InfoFormat("login {0}", user.Password); // expect-finding: cs.sensitive-log covers: log4net
        }

        // Safe: non-sensitive fields, and ordinary Info / Warn / Trace receivers that are not loggers.
        public void LoginLevelsSafe(User user, Dialog dialog, Catalog catalog, ActivityTracer tracer)
        {
            logger.Info("login " + user.Email);
            logger.Warn("tokens used {0}", user.TokenCount);
            log.InfoFormat("login {0}", user.Email);
            dialog.Info("Your password: " + user.Password);
            catalog.Warn(user.Token);
            tracer.Trace(user.Secret);
            blogPost.InfoFormat("{0}", user.Password);
            // Fix pass: a domain object whose name merely ends in "Log" is not a logger.
            changeLog.Info(user.Secret);
            auditLog.Warn(user.Token);
        }
    }
}
