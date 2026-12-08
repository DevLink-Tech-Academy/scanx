class UserDao extends BaseDao { @Override protected String where(String p) { return " WHERE n='" + p + "'"; } }
