package ru.zentofxnx.domain.port;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.model.SyncState;

public interface CatalogRepository {
    List<Record> findPage(String query, String severity, String sort, int page, int size);

    long count(String query, String severity);

    Optional<Record> findById(String id);

    Set<String> findExistingIds(List<String> ids);

    void saveRecord(Record record);

    SyncState getSyncState();

    boolean claimSyncAttemptIfDue(Instant attemptedAt, Instant earliestAllowedAt);

    void saveSync(List<Record> records, List<String> removedIds, Instant completedAt, String etag);

    void recordSyncFailure(String message);

    void clearSyncError();
}
