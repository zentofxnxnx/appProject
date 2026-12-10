package ru.zentofxnx.infrastructure.cvesource;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Component;
import ru.zentofxnx.domain.model.Record;

@Component
public class RecordParser {
    private static final List<String> CVSS_KEYS = List.of(
            "cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"
    );

    public Record parse(JsonNode root, String requestedId) {
        JsonNode metadata = root.path("cveMetadata");
        String id = text(metadata, "cveId", requestedId);
        JsonNode cna = root.path("containers").path("cna");
        String title = text(cna, "title", firstDescription(cna, id));
        String summary = firstDescription(cna, "No description provided.");
        Score score = findScore(root);
        OffsetDateTime publishedDateTime = parseDatePublished(text(metadata, "datePublished", null));
        LocalDate date = publishedDateTime == null ? null : publishedDateTime.toLocalDate();
        Instant publishedAt = publishedDateTime == null ? null : publishedDateTime.toInstant();

        return new Record(
                id,
                title,
                summary,
                score.severity(),
                score.value(),
                date,
                publishedAt,
                affectedProducts(cna.path("affected")),
                "https://www.cve.org/CVERecord?id=" + id
        );
    }

    private Score findScore(JsonNode root) {
        List<Score> scores = new ArrayList<>();
        JsonNode containers = root.path("containers");
        addScores(containers.path("cna").path("metrics"), scores);
        JsonNode adp = containers.path("adp");
        if (adp.isArray()) {
            adp.forEach(container -> addScores(container.path("metrics"), scores));
        }

        return scores.stream()
                .min(Comparator.comparingInt(Score::versionOrder))
                .orElse(new Score(null, "UNKNOWN", CVSS_KEYS.size()));
    }

    private void addScores(JsonNode metrics, List<Score> scores) {
        if (metrics.isArray()) {
            metrics.forEach(metric -> addMetric(metric, scores));
        } else if (metrics.isObject()) {
            addMetric(metrics, scores);
        }
    }

    private void addMetric(JsonNode metric, List<Score> scores) {
        for (int i = 0; i < CVSS_KEYS.size(); i++) {
            JsonNode cvss = metric.path(CVSS_KEYS.get(i));
            if (cvss.isObject() && cvss.path("baseScore").isNumber()) {
                String severity = text(cvss, "baseSeverity", severityFor(cvss.path("baseScore").asDouble()));
                scores.add(new Score(cvss.path("baseScore").asDouble(), severity.toUpperCase(Locale.ROOT), i));
            }
        }
    }

    private String affectedProducts(JsonNode affected) {
        if (!affected.isArray() || affected.isEmpty()) {
            return "Not specified";
        }

        List<String> products = new ArrayList<>();
        for (JsonNode product : affected) {
            String vendor = text(product, "vendor", null);
            String name = text(product, "product", null);
            if (name == null) {
                continue;
            }
            products.add(vendor == null || vendor.equalsIgnoreCase(name)
                    ? name
                    : vendor + " " + name);
        }
        return products.isEmpty() ? "Not specified" : String.join(", ", products);
    }

    private String firstDescription(JsonNode cna, String fallback) {
        JsonNode descriptions = cna.path("descriptions");
        if (!descriptions.isArray()) {
            return fallback;
        }
        for (JsonNode description : descriptions) {
            String value = text(description, "value", null);
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return fallback;
    }

    private String text(JsonNode node, String field, String fallback) {
        JsonNode value = node.path(field);
        return value.isTextual() && !value.asText().isBlank() ? value.asText() : fallback;
    }

    private OffsetDateTime parseDatePublished(String value) {
        if (value == null) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value);
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private String severityFor(double score) {
        if (score >= 9.0) return "CRITICAL";
        if (score >= 7.0) return "HIGH";
        if (score >= 4.0) return "MEDIUM";
        if (score > 0) return "LOW";
        return "NONE";
    }

    private record Score(Double value, String severity, int versionOrder) {
    }
}
