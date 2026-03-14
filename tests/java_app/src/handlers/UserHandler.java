public class UserHandler {
    private final Database db = new Database();

    public String getUser(String userId) {
        String sql = "SELECT * FROM users WHERE id = " + userId;
        return db.execute(sql);
    }
}
