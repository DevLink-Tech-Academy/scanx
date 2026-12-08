import java.sql.Statement;
class Impl implements Runner { Statement st; public void run(String s) { try { st.executeQuery("SELECT * FROM t WHERE n='" + s + "'"); } catch (Exception e) { } } }
