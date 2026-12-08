// dao/UserDao.java
package dao;
public class UserDao {
  java.sql.Statement stmt;
  public void findById(String id) throws Exception {
    String q = "SELECT * FROM users WHERE id = '" + id + "'";
    stmt.executeQuery(q); // seeded: java.sql-injection (via caller)
  }
}
