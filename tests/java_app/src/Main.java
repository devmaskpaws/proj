public class Main {
    public static void main(String[] args) {
        String userId = args.length > 0 ? args[0] : "1";
        UserHandler handler = new UserHandler();
        handler.getUser(userId);
    }
}
