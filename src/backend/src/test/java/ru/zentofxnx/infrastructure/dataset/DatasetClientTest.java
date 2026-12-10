package ru.zentofxnx.infrastructure.dataset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;
import ru.zentofxnx.application.exception.DatasetException;
import ru.zentofxnx.domain.port.DatasetPort.ChangedRecord;
import ru.zentofxnx.infrastructure.cvesource.RecordParser;

class DatasetClientTest {
    private final DatasetClient client = new DatasetClient(
            mock(RestClient.class),
            new ObjectMapper(),
            new RecordParser()
    );

    @Test
    void parsesOnlyChangesAfterTheSyncWatermarkAndDeduplicatesIds() throws Exception {
        var root = new ObjectMapper().readTree("""
                [
                  {
                    "fetchTime": "2026-12-03T18:00:00Z",
                    "new": [{
                      "cveId": "CVE-2026-12345",
                      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/12xxx/CVE-2026-12345.json"
                    }]
                  },
                  {
                    "fetchTime": "2026-12-03T16:00:00Z",
                    "updated": [{
                      "cveId": "CVE-2026-12345",
                      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/12xxx/CVE-2026-12345.json"
                    }],
                    "new": [{
                      "cveId": "CVE-2026-54321",
                      "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/54xxx/CVE-2026-54321.json"
                    }]
                  }
                ]
                """);

        var result = client.parseDeltaLog(
                root,
                Instant.parse("2026-12-03T17:00:00Z"),
                "\"etag-value\""
        );

        assertThat(result.etag()).isEqualTo("\"etag-value\"");
        assertThat(result.oldestEntry()).isEqualTo(Instant.parse("2026-12-03T16:00:00Z"));
        assertThat(result.changes()).extracting(ChangedRecord::id)
                .containsExactly("CVE-2026-12345");
    }

    @Test
    void rejectsRecordLinksOutsideTheOfficialDatasetHost() throws Exception {
        var root = new ObjectMapper().readTree("""
                [{
                  "fetchTime": "2026-12-03T18:00:00Z",
                  "new": [{
                    "cveId": "CVE-2026-12345",
                    "githubLink": "https://example.com/CVE-2026-12345.json"
                  }]
                }]
                """);

        assertThatThrownBy(() -> client.parseDeltaLog(
                root,
                Instant.parse("2026-12-03T17:00:00Z"),
                null
        )).isInstanceOf(DatasetException.class)
                .hasMessageContaining("invalid record URL");
    }

    @Test
    void initialSyncSkipsUpdatesToOlderRecords() throws Exception {
        var root = new ObjectMapper().readTree("""
                [{
                  "fetchTime": "2026-12-03T18:00:00Z",
                  "updated": [{
                    "cveId": "CVE-2026-12345",
                    "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/12xxx/CVE-2026-12345.json"
                  }],
                  "new": [{
                    "cveId": "CVE-2026-54321",
                    "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/54xxx/CVE-2026-54321.json"
                  }]
                }]
                """);

        var result = client.parseDeltaLog(
                root,
                Instant.parse("2026-12-03T17:00:00Z"),
                true,
                null
        );

        assertThat(result.changes()).extracting(ChangedRecord::id)
                .containsExactly("CVE-2026-54321");
    }
}
