abstract class BaseDao { String find(String p) { return "SELECT * FROM t" + where(p); } protected String where(String p) { return ""; } }
