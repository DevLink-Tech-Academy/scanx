using System.Diagnostics;

namespace Fixtures
{
    class CmdInjection
    {
        // Vulnerable: user-controlled data reaches Process.Start unsanitized.
        void Vulnerable()
        {
            string cmd;
            cmd = Request.QueryString["c"];
            Process.Start(cmd); // expect-finding: cs.cmd-injection covers: System.Diagnostics.Process
        }

        // Hardened: a fixed literal command with its arguments passed
        // separately, never built from user input.
        void Safe()
        {
            Process.Start("notepad.exe", "readonly.txt");
        }

        // Vulnerable: a ProcessStartInfo built from request data, then started.
        void VulnerableStartInfoCtor()
        {
            string arg = Request.QueryString["arg"];
            var psi = new ProcessStartInfo("cmd.exe", "/c dir " + arg);
            Process.Start(psi); // expect-finding: cs.cmd-injection covers: ProcessStartInfo
        }

        void VulnerableStartInfoProps()
        {
            string arg = Request.QueryString["arg"];
            var psi = new ProcessStartInfo();
            psi.FileName = "cmd.exe";
            psi.Arguments = "/c dir " + arg; // expect-finding: cs.cmd-injection covers: ProcessStartInfo
            Process.Start(psi);
        }

        void VulnerableStartInfoMember()
        {
            string prog = Request.Form["prog"];
            var p = new Process();
            p.StartInfo.FileName = prog; // expect-finding: cs.cmd-injection covers: ProcessStartInfo
            p.Start();
        }

        // Hardened: fixed program and arguments; an unrelated FileName property takes request data.
        void SafeStartInfo(UploadRecord record)
        {
            string name = Request.Form["name"];
            record.FileName = name;
            var psi = new ProcessStartInfo("git", "status");
            psi.Arguments = "--porcelain";
            Process.Start(psi);
        }

        // Vulnerable: CliWrap with a request-controlled program / argument string.
        async Task VulnerableCliWrap()
        {
            string branch = Request.QueryString["branch"];
            await Cli.Wrap("git").WithArguments("log " + branch).ExecuteAsync(); // expect-finding: cs.cmd-injection covers: CliWrap
        }

        async Task VulnerableCliWrapTarget()
        {
            string tool = Request.QueryString["tool"];
            await Cli.Wrap(tool).ExecuteAsync(); // expect-finding: cs.cmd-injection covers: CliWrap
        }

        // Hardened: CliWrap's argument array / builder escapes each argument.
        async Task SafeCliWrap()
        {
            string branch = Request.QueryString["branch"];
            await Cli.Wrap("git").WithArguments(new[] { "log", branch }).ExecuteAsync();
            await Cli.Wrap("git").WithArguments(args => args.Add("log").Add(branch)).ExecuteAsync();
        }
    }
}
