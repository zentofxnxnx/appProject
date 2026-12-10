package ru.zentofxnx.api;

import java.time.Instant;
import java.time.LocalDate;

public record RecordResponse(
        String id,
        String title,
        String summary,
        String severity,
        Double cvssScore,
        LocalDate date,
        Instant publishedAt,
        String affected,
        String sourceUrl
) {
}
