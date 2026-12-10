package ru.zentofxnx.infrastructure.cvesource;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class RecordParserTest {
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final RecordParser parser = new RecordParser();

    @Test
    void parsesPublishedRecordAndCvssSeverity() throws Exception {
        var record = objectMapper.readTree("""
                {
                  "cveMetadata": {
                    "cveId": "CVE-2021-44228",
                    "datePublished": "2021-12-10T00:00:00.000Z"
                  },
                  "containers": {
                    "cna": {
                      "title": "Log4j vulnerability",
                      "descriptions": [{"lang": "en", "value": "A test description."}],
                      "affected": [{"vendor": "Apache", "product": "Log4j"}],
                      "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
                    }
                  }
                }
                """);

        var result = parser.parse(record, "CVE-2021-44228");

        assertThat(result.id()).isEqualTo("CVE-2021-44228");
        assertThat(result.title()).isEqualTo("Log4j vulnerability");
        assertThat(result.summary()).isEqualTo("A test description.");
        assertThat(result.severity()).isEqualTo("CRITICAL");
        assertThat(result.cvssScore()).isEqualTo(9.8);
        assertThat(result.date()).hasToString("2021-12-10");
        assertThat(result.publishedAt()).isEqualTo(Instant.parse("2021-12-10T00:00:00Z"));
        assertThat(result.affected()).isEqualTo("Apache Log4j");
    }

    @Test
    void handlesRecordsWithoutMetricsOrAffectedProducts() throws Exception {
        var record = objectMapper.readTree("""
                {
                  "cveMetadata": {"cveId": "CVE-2024-12345"},
                  "containers": {"cna": {"descriptions": []}}
                }
                """);

        var result = parser.parse(record, "CVE-2024-12345");

        assertThat(result.severity()).isEqualTo("UNKNOWN");
        assertThat(result.cvssScore()).isNull();
        assertThat(result.publishedAt()).isNull();
        assertThat(result.summary()).isEqualTo("No description provided.");
        assertThat(result.affected()).isEqualTo("Not specified");
    }
}
