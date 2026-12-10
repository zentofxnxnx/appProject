package ru.zentofxnx.domain.model;

import java.time.Instant;

public record SyncState(
        Instant lastSuccessfulSyncAt,
        Instant lastSyncAttemptAt,
        String deltaLogEtag,
        String lastError,
        int lastSyncRecordCount
) {
}
