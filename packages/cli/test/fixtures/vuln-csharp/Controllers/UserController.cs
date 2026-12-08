// Controllers/UserController.cs — source here, sink in Data/UserDao.cs (cross-file)
using System.Web;
using VulnApp.Data;

namespace VulnApp.Controllers
{
    public class UserController
    {
        public void Lookup(HttpRequest Request, IUserDao dao)
        {
            string id;
            id = Request.QueryString["id"];
            dao.FindById(id); // taint crosses into Data/UserDao.cs
        }
    }
}
