package ru.zentofxnx.api;

import java.time.Instant;

public record SyncStatusResponse(
        boolean running,
        Instant lastSuccessfulSyncAt,
        String lastError,
        int lastSyncRecordCount
) {
}
