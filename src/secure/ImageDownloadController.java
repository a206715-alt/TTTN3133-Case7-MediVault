/*
 * TTTN3133 Case Study 7 - MediVault
 * Flaw 5 secure reference: server-side object-level authorization.
 *
 * Authentication alone is not sufficient.  Before any image bytes are
 * released, the service proves that the authenticated clinician is assigned
 * to the requested study.  Denials are fail-closed and reveal no study data.
 */
import java.io.IOException;
import java.io.OutputStream;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class ImageDownloadController {
    private static final String ASSIGNMENT_SQL =
            "SELECT 1 FROM assignments WHERE user_id = ? AND study_uid = ?";

    private final Connection db;

    public ImageDownloadController(Connection db) {
        this.db = db;
    }

    public boolean isAssigned(String authenticatedUserId, String studyUid)
            throws SQLException {
        if (authenticatedUserId == null || authenticatedUserId.isBlank()
                || studyUid == null || studyUid.isBlank()) {
            return false;
        }

        try (PreparedStatement statement = db.prepareStatement(ASSIGNMENT_SQL)) {
            statement.setString(1, authenticatedUserId);
            statement.setString(2, studyUid);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next();
            }
        }
    }

    public void download(String authenticatedUserId, String studyUid, OutputStream out)
            throws SQLException, IOException {
        if (!isAssigned(authenticatedUserId, studyUid)) {
            // A production controller returns 403, or 404 when hiding the
            // existence of the study is preferred.  No image bytes are sent.
            throw new SecurityException("Study is not assigned to the authenticated user");
        }

        // The image-store lookup and byte stream are intentionally omitted in
        // this reference unit; the authorization gate above must precede them.
        out.flush();
    }
}
