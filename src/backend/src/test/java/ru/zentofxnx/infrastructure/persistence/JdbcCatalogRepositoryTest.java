package ru.zentofxnx.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import ru.zentofxnx.domain.model.Record;

@JdbcTest
@Import(JdbcCatalogRepository.class)
class JdbcCatalogRepositoryTest {
    @Autowired
    private JdbcCatalogRepository database;

    @Test
    void allowsOnlyOneSyncAttemptPerIntervalAcrossRequests() {
        Instant firstAttempt = Instant.parse("2026-12-03T18:00:00Z");

        assertThat(database.claimSyncAttemptIfDue(firstAttempt, firstAttempt.minus(Duration.ofMinutes(15))))
                .isTrue();
        assertThat(database.claimSyncAttemptIfDue(
                firstAttempt.plus(Duration.ofMinutes(2)),
                firstAttempt.minus(Duration.ofMinutes(13))
        )).isFalse();
        assertThat(database.claimSyncAttemptIfDue(
                firstAttempt.plus(Duration.ofMinutes(15)),
                firstAttempt
        )).isTrue();
        assertThat(database.getSyncState().lastSyncAttemptAt())
                .isEqualTo(firstAttempt.plus(Duration.ofMinutes(15)));
    }

    @Test
    void persistsRecordsAndReturnsFilteredPages() {
        String longTitle = "A".repeat(2_200);
        var records = List.of(
                new Record(
                        "CVE-2026-12345",
                        longTitle,
                        "A sample description",
                        "HIGH",
                        8.1,
                        LocalDate.parse("2026-12-01"),
                        Instant.parse("2026-12-01T10:15:00Z"),
                        "Example Product",
                        "https://www.cve.org/CVERecord?id=CVE-2026-12345"
                ),
                new Record(
                        "CVE-2026-54321",
                        "Another vulnerability",
                        "Another description",
                        "LOW",
                        2.4,
                        LocalDate.parse("2026-12-02"),
                        Instant.parse("2026-12-02T11:30:00Z"),
                        "Another Product",
                        "https://www.cve.org/CVERecord?id=CVE-2026-54321"
                )
        );

        database.saveSync(records, List.of(), Instant.parse("2026-12-03T18:00:00Z"), "\"etag\"");

        assertThat(database.count(null, null)).isEqualTo(2);
        assertThat(database.findPage("sample", "HIGH", "cvss_desc", 0, 10))
                .extracting(Record::id)
                .containsExactly("CVE-2026-12345");
        assertThat(database.findById("CVE-2026-12345"))
                .get()
                .extracting(Record::title)
                .isEqualTo(longTitle);
        assertThat(database.findById("CVE-2026-12345"))
                .get()
                .extracting(Record::publishedAt)
                .isEqualTo(Instant.parse("2026-12-01T10:15:00Z"));
        assertThat(database.getSyncState().lastSuccessfulSyncAt())
                .isEqualTo(Instant.parse("2026-12-03T18:00:00Z"));
    }

    @Test
    void savesPublicationTimestampForIndividualRecords() {
        Instant publishedAt = Instant.parse("2026-12-01T10:15:00Z");
        var record = new Record(
                "CVE-2026-12345",
                "Sample vulnerability",
                "A sample description",
                "HIGH",
                8.1,
                LocalDate.parse("2026-12-01"),
                publishedAt,
                "Example Product",
                "https://www.cve.org/CVERecord?id=CVE-2026-12345"
        );

        database.saveRecord(record);

        assertThat(database.findById(record.id()))
                .get()
                .extracting(Record::publishedAt)
                .isEqualTo(publishedAt);
    }

    @Test
    void sortsPagesByExactPublicationTimeWithUndatedRecordsLast() {
        var records = List.of(
                new Record(
                        "CVE-2026-12345",
                        "Older publication",
                        "Description",
                        "HIGH",
                        8.1,
                        LocalDate.parse("2026-12-03"),
                        Instant.parse("2026-12-03T11:59:00Z"),
                        "Product",
                        "https://www.cve.org/CVERecord?id=CVE-2026-12345"
                ),
                new Record(
                        "CVE-2026-12346",
                        "Newer publication",
                        "Description",
                        "HIGH",
                        8.1,
                        LocalDate.parse("2026-12-03"),
                        Instant.parse("2026-12-03T12:00:00Z"),
                        "Product",
                        "https://www.cve.org/CVERecord?id=CVE-2026-12346"
                ),
                new Record(
                        "CVE-2026-12347",
                        "Publication time missing",
                        "Description",
                        "HIGH",
                        8.1,
                        LocalDate.parse("2026-12-04"),
                        null,
                        "Product",
                        "https://www.cve.org/CVERecord?id=CVE-2026-12347"
                )
        );
        database.saveSync(records, List.of(), Instant.parse("2026-12-04T18:00:00Z"), null);

        assertThat(database.findPage(null, null, "published_at_desc", 0, 10))
                .extracting(Record::id)
                .containsExactly("CVE-2026-12346", "CVE-2026-12345", "CVE-2026-12347");
    }

    @Test
    void removesRecordsThatAreNoLongerPublished() {
        var record = new Record(
                "CVE-2026-12345",
                "Sample vulnerability",
                "A sample description",
                "HIGH",
                8.1,
                LocalDate.parse("2026-12-01"),
                Instant.parse("2026-12-01T10:15:00Z"),
                "Example Product",
                "https://www.cve.org/CVERecord?id=CVE-2026-12345"
        );
        database.saveSync(List.of(record), List.of(), Instant.parse("2026-12-03T18:00:00Z"), null);

        database.saveSync(List.of(), List.of("CVE-2026-12345"), Instant.parse("2026-12-03T19:00:00Z"), null);

        assertThat(database.count(null, null)).isZero();
    }
}
