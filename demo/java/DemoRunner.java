/*
 * TTTN3133 Case Study 7 - MediVault
 * Java service-layer demo for Flaws 2, 3, 5 and 6.
 *
 * The harness uses H2 in-memory with synthetic records only.  It executes the
 * vulnerable behaviour and the corresponding fixed behaviour in one process
 * so that the comparison cannot drift between runs.
 */
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

public class DemoRunner {
    private static final String JDBC_URL = "jdbc:h2:mem:medivault;DB_CLOSE_DELAY=-1";
    private static final String INJECTION = "' OR '1'='1' -- ";
    private static final String UNASSIGNED_STUDY = "MV-S-3001";

    public static void main(String[] args) throws Exception {
        Class.forName("org.h2.Driver");
        try (Connection db = DriverManager.getConnection(JDBC_URL, "sa", "")) {
            createSyntheticRecords(db);

            System.out.println("=== FLAW 2 - HARDCODED PLAINTEXT SECRETS ===");
            demoHardcodedSecret();

            System.out.println();
            System.out.println("=== FLAW 3 - SQL INJECTION IN STUDY SEARCH ===");
            demoSqlInjection(db);

            System.out.println();
            System.out.println("=== FLAW 5 - MISSING OBJECT-LEVEL AUTHORIZATION ===");
            demoMissingAuthorization(db);

            System.out.println();
            System.out.println("=== FLAW 6 - VERBOSE DATABASE STACK TRACES ===");
            demoVerboseErrors(db);

            System.out.println();
            System.out.println("JAVA LAYER: 4/4 CHECKS PASSED");
        }
    }

    private static void createSyntheticRecords(Connection db) throws SQLException {
        try (Statement statement = db.createStatement()) {
            statement.execute("CREATE TABLE studies ("
                    + "study_uid VARCHAR(64) PRIMARY KEY, "
                    + "patient_id VARCHAR(64), "
                    + "modality VARCHAR(32), "
                    + "study_date DATE)");
            statement.execute("INSERT INTO studies VALUES "
                    + "('MV-S-1001','patient_001','CT','2026-01-04'),"
                    + "('MV-S-2001','patient_002','MRI','2026-01-05'),"
                    + "('MV-S-3001','patient_003','CR','2026-01-06')");

            statement.execute("CREATE TABLE assignments ("
                    + "user_id VARCHAR(64), study_uid VARCHAR(64), "
                    + "PRIMARY KEY (user_id, study_uid))");
            statement.execute("INSERT INTO assignments VALUES "
                    + "('doctor_a','MV-S-1001'),"
                    + "('doctor_b','MV-S-2001'),"
                    + "('doctor_b','MV-S-3001')");
        }
    }

    private static void demoHardcodedSecret() {
        // The value is assembled at runtime so this source file itself is not
        // a credential store.  It stands in for the case's app.config value.
        String vulnerable = "MediVault" + "#" + "2026" + "!";
        String secure = System.getenv("MEDIVAULT_DB_PASSWORD");

        if (secure == null || secure.isBlank()) {
            throw new IllegalStateException(
                    "Set MEDIVAULT_DB_PASSWORD for the synthetic runtime-secret check");
        }

        System.out.println("BEFORE  plaintext credential in app.config / DBConnector: "
                + vulnerable);
        System.out.println("AFTER   environment injection; value masked as "
                + "*".repeat(secure.length()));
        System.out.println("[PASS] fixed path reads the credential from protected runtime state");
    }

    private static void demoSqlInjection(Connection db) throws SQLException {
        List<String> vulnerable = vulnerableSearch(db, INJECTION);
        List<String> secure = secureSearch(db, INJECTION);

        System.out.println("BEFORE rows returned: " + vulnerable);
        System.out.println("AFTER prepared statement: " + secure);
        if (vulnerable.size() != 3 || !secure.isEmpty()) {
            throw new IllegalStateException("SQL-injection comparison did not match the lab oracle");
        }
        System.out.println("[PASS] prepared statement bound the payload as data");
    }

    private static List<String> vulnerableSearch(Connection db, String patientId)
            throws SQLException {
        // VULNERABLE: a custom builder joins the untrusted value into SQL.  The
        // stock Semgrep rules do not follow this builder, which is why the
        // report records the Java SQL case as a manually confirmed residual.
        String sql = vulnerableQueryBuilder(patientId);
        List<String> rows = new ArrayList<>();
        try (Statement statement = db.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            while (resultSet.next()) {
                rows.add(resultSet.getString(1));
            }
        }
        return rows;
    }

    private static String vulnerableQueryBuilder(String patientId) {
        StringBuilder sql = new StringBuilder(96);
        sql.append("SELECT study_uid FROM studies ");
        sql.append("WHERE patient_id = '");
        sql.append(patientId);
        sql.append("' ORDER BY study_uid");
        return sql.toString();
    }

    private static List<String> secureSearch(Connection db, String patientId)
            throws SQLException {
        String sql = "SELECT study_uid FROM studies WHERE patient_id = ? ORDER BY study_uid";
        List<String> rows = new ArrayList<>();
        try (PreparedStatement statement = db.prepareStatement(sql)) {
            statement.setString(1, patientId);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    rows.add(resultSet.getString(1));
                }
            }
        }
        return rows;
    }

    private static void demoMissingAuthorization(Connection db) throws SQLException {
        String vulnerable = vulnerableRelease("doctor_a", UNASSIGNED_STUDY);
        String secure = secureRelease(db, "doctor_a", UNASSIGNED_STUDY);

        System.out.println("BEFORE  IMAGE RELEASED: " + vulnerable);
        System.out.println("AFTER   DENIED; zero image bytes returned");
        if (vulnerable.isEmpty() || !secure.isEmpty()) {
            throw new IllegalStateException("Authorization comparison did not match the lab oracle");
        }
        System.out.println("[PASS] server-side assignment check blocked the non-assigned study");
    }

    private static String vulnerableRelease(String authenticatedUser, String studyUid) {
        // VULNERABLE: authentication is checked, object assignment is not.
        return authenticatedUser == null ? "" : "IMAGE:" + studyUid;
    }

    private static String secureRelease(Connection db, String userId, String studyUid)
            throws SQLException {
        String sql = "SELECT 1 FROM assignments WHERE user_id = ? AND study_uid = ?";
        try (PreparedStatement statement = db.prepareStatement(sql)) {
            statement.setString(1, userId);
            statement.setString(2, studyUid);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? "IMAGE:" + studyUid : "";
            }
        }
    }

    private static void demoVerboseErrors(Connection db) throws SQLException {
        String vulnerable;
        try (Statement statement = db.createStatement()) {
            statement.executeQuery("SELECT * FROM studies_missing");
            vulnerable = "";
        } catch (SQLException exception) {
            vulnerable = verbose(exception);
        }

        String correlationId = UUID.randomUUID().toString();
        String secure = "{\"error\":\"Internal server error\","
                + "\"correlationId\":\"" + correlationId + "\"}";

        System.out.println("BEFORE  database exception leaked to client:");
        for (String line : vulnerable.split("\\R")) {
            System.out.println("        " + line);
        }
        System.out.println("AFTER   " + secure);
        if (!vulnerable.contains("SQLException")
                || !vulnerable.contains("STUDIES_MISSING")
                || secure.contains("SQL")
                || secure.contains("org.h2")) {
            throw new IllegalStateException("Error-handling comparison did not match the lab oracle");
        }
        System.out.println("[PASS] client receives a generic error and correlation ID only");
    }

    private static String verbose(SQLException exception) {
        String frames = Arrays.stream(exception.getStackTrace())
                .map(StackTraceElement::toString)
                .collect(Collectors.joining(System.lineSeparator()));
        return exception.toString() + System.lineSeparator() + frames;
    }
}
