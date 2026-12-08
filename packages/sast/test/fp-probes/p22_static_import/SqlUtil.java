package u;
import java.sql.Statement;
public class SqlUtil { public static void runQuery(Statement st, String s) throws Exception { st.executeQuery("SELECT * FROM t WHERE n='" + s + "'"); } }
