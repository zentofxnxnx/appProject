package ru.zentofxnx.domain.model;

import java.time.Instant;

public record SyncStatus(
        boolean running,
        Instant lastSuccessfulSyncAt,
        String lastError,
        int lastSyncRecordCount
) {
}
