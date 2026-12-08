// safe/Safe.java — silent
package safe;
class Safe {
  void ok(java.sql.PreparedStatement ps) throws Exception {
    ps.setString(1, "constant");
    ps.executeQuery();
  }
}
