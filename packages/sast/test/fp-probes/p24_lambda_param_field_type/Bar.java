import java.sql.Statement;
class Bar { Statement st; void run(String s) throws Exception { st.executeQuery("SELECT * FROM t WHERE n='" + s + "'"); } }
