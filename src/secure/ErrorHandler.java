/*
 * TTTN3133 Case Study 7 - MediVault
 * Flaw 6 secure reference: generic client errors with correlation identifiers.
 *
 * Raw SQL exceptions, schema names, query fragments and filesystem paths never
 * reach the client.  Detailed diagnostics belong in access-controlled logs and
 * must be redacted before storage.
 */
import java.util.UUID;

public final class ErrorHandler {
    private ErrorHandler() {
    }

    public static String handle(Exception exception, ResponseSink response) {
        String correlationId = UUID.randomUUID().toString();

        // A production logger would record the correlation identifier and a
        // redacted event category, never credentials, PHI, SQL or raw paths.
        System.err.println("event=study-search-failed class="
                + exception.getClass().getSimpleName()
                + " correlationId=" + correlationId);

        response.setStatus(500);
        response.setContentType("application/json");
        return "{\"error\":\"Internal server error\","
                + "\"correlationId\":\"" + correlationId + "\"}";
    }

    public interface ResponseSink {
        void setStatus(int status);

        void setContentType(String contentType);
    }
}
