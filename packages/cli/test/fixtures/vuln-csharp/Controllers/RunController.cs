// Controllers/RunController.cs — intra flow
using System.Diagnostics;
using System.Web;

namespace VulnApp.Controllers
{
    public class RunController
    {
        public void Run(HttpRequest Request)
        {
            string exe;
            exe = Request.Form["exe"];
            Process.Start(exe); // seeded: cs.cmd-injection
        }
    }
}
