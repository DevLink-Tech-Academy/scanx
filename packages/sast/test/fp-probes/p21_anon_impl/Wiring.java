import java.sql.Statement;
class Wiring { Runner make(Statement st) { return new Runner() { public void run(String s) { try { st.executeQuery("SELECT * FROM t WHERE n='" + s + "'"); } catch (Exception e) { } } }; } }
