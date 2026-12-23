/*
 * TTTN3133 Case Study 7 - MediVault
 * Flaw 3 secure reference: bound parameters for study search.
 *
 * User-controlled values are never concatenated into SQL.  Sort and column
 * identifiers cannot be parameterized, so this class deliberately accepts no
 * caller-supplied identifiers at all.
 */
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class StudySearchController {
    private static final String SEARCH_SQL =
            "SELECT study_uid, modality, study_date FROM studies WHERE patient_id = ?";

    private final Connection db;

    public StudySearchController(Connection db) {
        this.db = db;
    }

    public List<String> search(String patientId) throws SQLException {
        if (patientId == null || patientId.isBlank() || patientId.length() > 128) {
            return List.of();
        }

        List<String> rows = new ArrayList<>();
        try (PreparedStatement statement = db.prepareStatement(SEARCH_SQL)) {
            statement.setString(1, patientId);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    rows.add(resultSet.getString("study_uid"));
                }
            }
        }
        return rows;
    }
}
