/*
 * TTTN3133 Case Study 7 - MediVault
 * Flaw 2 secure reference: runtime secret loading.
 *
 * No credential is stored in source, app.config or a build artifact.  The
 * process reads a least-privilege database identity from its protected
 * runtime environment and fails closed when either value is missing.
 */
import java.util.Map;

public final class SecretsLoader {
    private SecretsLoader() {
    }

    public static DatabaseCredentials load(Map<String, String> environment) {
        String user = environment.get("MEDIVAULT_DB_USER");
        String password = environment.get("MEDIVAULT_DB_PASSWORD");

        if (user == null || user.isBlank() || password == null || password.isBlank()) {
            throw new IllegalStateException("MediVault database credentials are not configured");
        }
        return new DatabaseCredentials(user, password);
    }

    public record DatabaseCredentials(String user, String password) {
        @Override
        public String toString() {
            // Never include the credential value in logs or exception text.
            return "DatabaseCredentials[user=" + user + ", password=***]";
        }
    }
}
