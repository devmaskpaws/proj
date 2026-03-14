public class Validator {
    public boolean isValidEmail(String email) {
        return email != null && email.contains("@");
    }
}
