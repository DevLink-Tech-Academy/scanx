// web/UserController.java — source here, sink in dao/UserDao.java (cross-file)
package web;
class UserController {
  void lookup(javax.servlet.http.HttpServletRequest request, dao.UserDao dao) throws Exception {
    String id = request.getParameter("id");
    dao.findById(id); // taint crosses into UserDao.findById
  }
}
