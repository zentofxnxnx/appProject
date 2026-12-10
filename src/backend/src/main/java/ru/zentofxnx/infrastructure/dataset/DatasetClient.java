package ru.zentofxnx.infrastructure.dataset;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import ru.zentofxnx.application.exception.DatasetException;
import ru.zentofxnx.domain.port.DatasetPort;
import ru.zentofxnx.domain.port.DatasetPort.ChangedRecord;
import ru.zentofxnx.domain.port.DatasetPort.DeltaLog;
import ru.zentofxnx.domain.port.DatasetPort.FetchedRecord;
import ru.zentofxnx.infrastructure.cvesource.RecordParser;

@Component
public class DatasetClient implements DatasetPort {
    private static final URI DELTA_LOG_URI = URI.create(
            "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
    );
    private static final Pattern CVE_ID_PATTERN = Pattern.compile("^CVE-\\d{4}-\\d{4,}$");

    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final RecordParser parser;

    public DatasetClient(
            RestClient cveDatasetRestClient,
            ObjectMapper objectMapper,
            RecordParser parser
    ) {
        this.restClient = cveDatasetRestClient;
        this.objectMapper = objectMapper;
        this.parser = parser;
    }

    @Override
    public DeltaLog fetchDeltaLog(String etag, Instant since, boolean initialSync) {
        return restClient.get()
                .uri(DELTA_LOG_URI)
                .headers(headers -> {
                    if (etag != null && !etag.isBlank()) {
                        headers.setIfNoneMatch(etag);
                    }
                })
                .exchange((request, response) -> {
                    int status = response.getStatusCode().value();
                    String responseEtag = response.getHeaders().getETag();
                    if (status == 304) {
                        return new DeltaLog(true, etag, null, List.of());
                    }
                    if (!response.getStatusCode().is2xxSuccessful()) {
                        throw new DatasetException(
                                "CVE dataset returned HTTP " + status + " for the change log"
                        );
                    }
                    try {
                        JsonNode root = objectMapper.readTree(response.getBody().readAllBytes());
                        return parseDeltaLog(root, since, initialSync, responseEtag);
                    } catch (IOException exception) {
                        throw new DatasetException("Could not read the CVE dataset change log", exception);
                    }
                });
    }

    @Override
    public FetchedRecord fetchRecord(ChangedRecord changedRecord) {
        String body = restClient.get()
                .uri(changedRecord.source())
                .retrieve()
                .body(String.class);
        if (body == null) {
            throw new DatasetException("CVE dataset returned an empty record for " + changedRecord.id());
        }
        JsonNode record;
        try {
            record = objectMapper.readTree(body);
        } catch (IOException exception) {
            throw new DatasetException(
                    "CVE dataset returned invalid JSON for " + changedRecord.id(),
                    exception
            );
        }
        String actualId = record.path("cveMetadata").path("cveId").asText();
        if (!changedRecord.id().equals(actualId)) {
            throw new DatasetException(
                    "CVE dataset record ID did not match " + changedRecord.id()
            );
        }
        String publishedAtValue = record.path("cveMetadata").path("datePublished").asText(null);
        Instant publishedAt = parsePublishedAt(publishedAtValue);
        return new FetchedRecord(
                changedRecord,
                record.path("cveMetadata").path("state").asText(),
                publishedAt,
                parser.parse(record, changedRecord.id())
        );
    }

    DeltaLog parseDeltaLog(JsonNode root, Instant since, String etag) {
        return parseDeltaLog(root, since, false, etag);
    }

    DeltaLog parseDeltaLog(JsonNode root, Instant since, boolean initialSync, String etag) {
        if (!root.isArray()) {
            throw new DatasetException("CVE dataset change log has an invalid format");
        }

        Instant oldestEntry = null;
        Map<String, ChangedRecord> changes = new LinkedHashMap<>();
        for (JsonNode entry : root) {
            Instant fetchTime = parseInstant(entry.path("fetchTime").asText(null));
            if (fetchTime == null) {
                continue;
            }
            if (oldestEntry == null || fetchTime.isBefore(oldestEntry)) {
                oldestEntry = fetchTime;
            }
            if (!fetchTime.isAfter(since)) {
                continue;
            }

            addChanges(entry.path("new"), true, changes);
            if (!initialSync) {
                addChanges(entry.path("updated"), false, changes);
            }
        }
        return new DeltaLog(false, etag, oldestEntry, new ArrayList<>(changes.values()));
    }

    private void addChanges(
            JsonNode records,
            boolean newRecord,
            Map<String, ChangedRecord> changes
    ) {
        if (!records.isArray()) {
            return;
        }
        for (JsonNode record : records) {
            String id = record.path("cveId").asText();
            if (!CVE_ID_PATTERN.matcher(id).matches()) {
                continue;
            }

            URI source = parseRecordUri(record.path("githubLink").asText(), id);
            changes.merge(
                    id,
                    new ChangedRecord(id, source, newRecord),
                    (previous, current) -> new ChangedRecord(
                            id,
                            current.source(),
                            previous.newRecord() || current.newRecord()
                    )
            );
        }
    }

    private URI parseRecordUri(String value, String id) {
        try {
            URI uri = URI.create(value);
            String path = uri.getPath();
            if (!"https".equals(uri.getScheme())
                    || !"raw.githubusercontent.com".equals(uri.getHost())
                    || path == null
                    || !path.startsWith("/CVEProject/cvelistV5/main/cves/")
                    || !path.endsWith("/" + id + ".json")) {
                throw new DatasetException("CVE dataset contains an invalid record URL for " + id);
            }
            return uri;
        } catch (IllegalArgumentException exception) {
            throw new DatasetException("CVE dataset contains an invalid record URL for " + id, exception);
        }
    }

    private Instant parseInstant(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException exception) {
            throw new DatasetException("CVE dataset contains an invalid change timestamp", exception);
        }
    }

    private Instant parsePublishedAt(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException exception) {
            throw new DatasetException(
                    "CVE dataset record contains an invalid publication date",
                    exception
            );
        }
    }
}
