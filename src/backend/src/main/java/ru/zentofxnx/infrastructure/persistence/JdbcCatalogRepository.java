package ru.zentofxnx.infrastructure.persistence;

import java.sql.Date;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.model.SyncState;
import ru.zentofxnx.domain.port.CatalogRepository;

@Service
public class JdbcCatalogRepository implements CatalogRepository {
    private static final String RECORD_COLUMNS = """
            id, title, summary, severity, cvss_score, published_date, published_at, affected, source_url
            """;

    private final JdbcTemplate jdbcTemplate;

    public JdbcCatalogRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<Record> findPage(
            String query,
            String severity,
            String sort,
            int page,
            int size
    ) {
        var conditions = new ArrayList<String>();
        var parameters = new ArrayList<Object>();

        if (query != null && !query.isBlank()) {
            String pattern = "%" + query.trim().toLowerCase() + "%";
            conditions.add("(LOWER(id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(affected) LIKE ?)");
            parameters.add(pattern);
            parameters.add(pattern);
            parameters.add(pattern);
            parameters.add(pattern);
        }
        if (severity != null && !severity.isBlank()) {
            conditions.add("severity = ?");
            parameters.add(severity);
        }

        String whereClause = conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
        String orderBy = switch (sort) {
            case "cvss_desc" -> "cvss_score DESC NULLS LAST, id DESC";
            case "cvss_asc" -> "cvss_score ASC NULLS LAST, id DESC";
            case "published_at_desc" ->
                    "published_at DESC NULLS LAST, published_date DESC NULLS LAST, id DESC";
            default -> "published_date DESC NULLS LAST, id DESC";
        };
        String sql = "SELECT " + RECORD_COLUMNS + " FROM cve_records" + whereClause
                + " ORDER BY " + orderBy + " LIMIT ? OFFSET ?";
        parameters.add(size);
        parameters.add((long) page * size);
        return jdbcTemplate.query(sql, this::mapRecord, parameters.toArray());
    }

    public long count(String query, String severity) {
        var conditions = new ArrayList<String>();
        var parameters = new ArrayList<Object>();

        if (query != null && !query.isBlank()) {
            String pattern = "%" + query.trim().toLowerCase() + "%";
            conditions.add("(LOWER(id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(affected) LIKE ?)");
            parameters.add(pattern);
            parameters.add(pattern);
            parameters.add(pattern);
            parameters.add(pattern);
        }
        if (severity != null && !severity.isBlank()) {
            conditions.add("severity = ?");
            parameters.add(severity);
        }

        String whereClause = conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions);
        Long count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM cve_records" + whereClause,
                Long.class,
                parameters.toArray()
        );
        return count == null ? 0 : count;
    }

    public Optional<Record> findById(String id) {
        List<Record> records = jdbcTemplate.query(
                "SELECT " + RECORD_COLUMNS + " FROM cve_records WHERE id = ?",
                this::mapRecord,
                id
        );
        return records.stream().findFirst();
    }

    public Set<String> findExistingIds(List<String> ids) {
        if (ids.isEmpty()) {
            return Set.of();
        }
        var existingIds = new java.util.HashSet<String>();
        for (int start = 0; start < ids.size(); start += 500) {
            List<String> batch = ids.subList(start, Math.min(start + 500, ids.size()));
            String placeholders = String.join(",", java.util.Collections.nCopies(batch.size(), "?"));
            existingIds.addAll(jdbcTemplate.queryForList(
                    "SELECT id FROM cve_records WHERE id IN (" + placeholders + ")",
                    String.class,
                    batch.toArray()
            ));
        }
        return Set.copyOf(existingIds);
    }

    @Transactional
    public void saveRecord(Record record) {
        jdbcTemplate.update(
                """
                MERGE INTO cve_records
                (id, title, summary, severity, cvss_score, published_date, published_at, affected, source_url,
                 last_modified_at)
                KEY (id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                record.id(),
                record.title(),
                record.summary(),
                record.severity(),
                record.cvssScore(),
                record.date() == null ? null : Date.valueOf(record.date()),
                toOffsetDateTime(record.publishedAt()),
                record.affected(),
                record.sourceUrl(),
                Timestamp.from(Instant.now())
        );
    }

    public SyncState getSyncState() {
        return jdbcTemplate.queryForObject(
                """
                SELECT last_successful_sync_at, last_sync_attempt_at, delta_log_etag, last_error,
                       last_sync_record_count
                FROM cve_sync_state WHERE id = 1
                """,
                (result, rowNumber) -> new SyncState(
                        toInstant(result.getTimestamp("last_successful_sync_at")),
                        toInstant(result.getTimestamp("last_sync_attempt_at")),
                        result.getString("delta_log_etag"),
                        result.getString("last_error"),
                        result.getInt("last_sync_record_count")
                )
        );
    }

    @Transactional
    public boolean claimSyncAttemptIfDue(Instant attemptedAt, Instant earliestAllowedAt) {
        return jdbcTemplate.update(
                """
                UPDATE cve_sync_state
                SET last_sync_attempt_at = ?
                WHERE id = 1
                  AND (last_sync_attempt_at IS NULL OR last_sync_attempt_at <= ?)
                """,
                Timestamp.from(attemptedAt),
                Timestamp.from(earliestAllowedAt)
        ) == 1;
    }

    @Transactional
    public void saveSync(
            List<Record> records,
            List<String> removedIds,
            Instant completedAt,
            String etag
    ) {
        Timestamp modifiedAt = Timestamp.from(completedAt);
        jdbcTemplate.batchUpdate(
                """
                MERGE INTO cve_records
                (id, title, summary, severity, cvss_score, published_date, published_at, affected, source_url,
                 last_modified_at)
                KEY (id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                records,
                250,
                (statement, record) -> {
                    statement.setString(1, record.id());
                    statement.setString(2, record.title());
                    statement.setString(3, record.summary());
                    statement.setString(4, record.severity());
                    if (record.cvssScore() == null) {
                        statement.setNull(5, java.sql.Types.DOUBLE);
                    } else {
                        statement.setDouble(5, record.cvssScore());
                    }
                    if (record.date() == null) {
                        statement.setNull(6, java.sql.Types.DATE);
                    } else {
                        statement.setDate(6, Date.valueOf(record.date()));
                    }
                    if (record.publishedAt() == null) {
                        statement.setNull(7, java.sql.Types.TIMESTAMP_WITH_TIMEZONE);
                    } else {
                        statement.setObject(7, toOffsetDateTime(record.publishedAt()));
                    }
                    statement.setString(8, record.affected());
                    statement.setString(9, record.sourceUrl());
                    statement.setTimestamp(10, modifiedAt);
                }
        );
        if (!removedIds.isEmpty()) {
            jdbcTemplate.batchUpdate(
                    "DELETE FROM cve_records WHERE id = ?",
                    removedIds,
                    250,
                    (statement, id) -> statement.setString(1, id)
            );
        }
        jdbcTemplate.update(
                """
                UPDATE cve_sync_state
                SET last_successful_sync_at = ?, delta_log_etag = ?, last_error = NULL,
                    last_sync_record_count = ?
                WHERE id = 1
                """,
                Timestamp.from(completedAt),
                etag,
                records.size()
        );
    }

    @Transactional
    public void recordSyncFailure(String message) {
        jdbcTemplate.update("UPDATE cve_sync_state SET last_error = ? WHERE id = 1", message);
    }

    @Transactional
    public void clearSyncError() {
        jdbcTemplate.update("UPDATE cve_sync_state SET last_error = NULL WHERE id = 1");
    }

    private Record mapRecord(ResultSet result, int rowNumber) throws SQLException {
        LocalDate date = result.getDate("published_date") == null
                ? null
                : result.getDate("published_date").toLocalDate();
        OffsetDateTime publishedAt = result.getObject("published_at", OffsetDateTime.class);
        return new Record(
                result.getString("id"),
                result.getString("title"),
                result.getString("summary"),
                result.getString("severity"),
                (Double) result.getObject("cvss_score"),
                date,
                publishedAt == null ? null : publishedAt.toInstant(),
                result.getString("affected"),
                result.getString("source_url")
        );
    }

    private OffsetDateTime toOffsetDateTime(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    private Instant toInstant(Timestamp timestamp) {
        return timestamp == null ? null : timestamp.toInstant();
    }

}
