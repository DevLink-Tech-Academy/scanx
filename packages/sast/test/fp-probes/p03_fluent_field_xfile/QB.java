class QB { private String where = ""; QB where(String p) { this.where = " WHERE n='" + p + "'"; return this; } String sql() { return "SELECT * FROM t" + where; } }
