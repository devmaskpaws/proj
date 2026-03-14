import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

public class Database {
    public String execute(String sql) {
        String result = "";
        try {
            Connection conn = DriverManager.getConnection("jdbc:sqlite:app.db");
            Statement stmt = conn.createStatement();
            stmt.execute(sql);
            result = "ok";
            stmt.close();
            conn.close();
        } catch (Exception e) {
            result = "error";
        }
        return result;
    }
}
