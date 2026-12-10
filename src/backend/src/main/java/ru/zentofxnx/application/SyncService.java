package ru.zentofxnx.application;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import ru.zentofxnx.application.exception.DatasetException;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.model.SyncState;
import ru.zentofxnx.domain.model.SyncStatus;
import ru.zentofxnx.domain.port.CatalogRepository;
import ru.zentofxnx.domain.port.DatasetPort;
import ru.zentofxnx.domain.port.DatasetPort.ChangedRecord;
import ru.zentofxnx.domain.port.DatasetPort.DeltaLog;
import ru.zentofxnx.domain.port.DatasetPort.FetchedRecord;

@Service
public class SyncService {
    private static final Logger LOGGER = LoggerFactory.getLogger(SyncService.class);

    private final CatalogRepository database;
    private final DatasetPort datasetClient;
    private final ExecutorService syncExecutor;
    private final ExecutorService recordFetchExecutor;
    private final Duration initialLookback;
    private final Duration syncInterval;
    private final Duration overlap;
    private final AtomicBoolean running = new AtomicBoolean();

    public SyncService(
            CatalogRepository database,
            DatasetPort datasetClient,
            @Qualifier("cveSyncExecutor") ExecutorService syncExecutor,
            @Qualifier("cveRecordFetchExecutor") ExecutorService recordFetchExecutor,
            @Value("${cve.sync.initial-lookback:PT168H}") Duration initialLookback,
            @Value("${cve.sync.interval:PT15M}") Duration syncInterval,
            @Value("${cve.sync.overlap:PT1H}") Duration overlap
    ) {
        this.database = database;
        this.datasetClient = datasetClient;
        this.syncExecutor = syncExecutor;
        this.recordFetchExecutor = recordFetchExecutor;
        this.initialLookback = initialLookback;
        this.syncInterval = syncInterval;
        this.overlap = overlap;
    }

    public void requestSyncIfDue() {
        if (!running.compareAndSet(false, true)) {
            return;
        }

        try {
            Instant now = Instant.now();
            if (!database.claimSyncAttemptIfDue(now, now.minus(syncInterval))) {
                running.set(false);
                return;
            }

            database.clearSyncError();
            SyncState state = database.getSyncState();
            syncExecutor.execute(() -> synchronize(state, now));
        } catch (RuntimeException exception) {
            running.set(false);
            throw exception;
        }
    }

    public SyncStatus getStatus() {
        SyncState state = database.getSyncState();
        return new SyncStatus(
                running.get(),
                state.lastSuccessfulSyncAt(),
                state.lastError(),
                state.lastSyncRecordCount()
        );
    }

    private void synchronize(SyncState state, Instant startedAt) {
        try {
            boolean initialSync = state.lastSuccessfulSyncAt() == null;
            Instant since = initialSync
                    ? startedAt.minus(initialLookback)
                    : state.lastSuccessfulSyncAt().minus(overlap);
            DeltaLog deltaLog = datasetClient.fetchDeltaLog(state.deltaLogEtag(), since, initialSync);

            if (!deltaLog.notModified()) {
                ensureHistoryAvailable(state, since, deltaLog);
            }

            Set<String> existingIds = initialSync
                    ? Set.of()
                    : database.findExistingIds(deltaLog.changes().stream().map(ChangedRecord::id).toList());
            List<FetchedRecord> fetchedRecords = fetchRecords(deltaLog.changes());
            List<Record> records = new ArrayList<>();
            List<String> removedIds = new ArrayList<>();
            for (FetchedRecord fetched : fetchedRecords) {
                if (!"PUBLISHED".equalsIgnoreCase(fetched.state())) {
                    removedIds.add(fetched.change().id());
                    continue;
                }
                if (initialSync && !wasPublishedSince(fetched.publishedAt(), since)) {
                    continue;
                }
                if (!initialSync
                        && !fetched.change().newRecord()
                        && !existingIds.contains(fetched.change().id())
                        && !wasPublishedSince(fetched.publishedAt(), since)) {
                    continue;
                }
                records.add(fetched.record());
            }

            database.saveSync(records, removedIds, Instant.now(), deltaLog.etag());
            LOGGER.info(
                    "CVE dataset sync completed: {} records updated, {} removed",
                    records.size(),
                    removedIds.size()
            );
        } catch (RuntimeException exception) {
            String message = exception.getMessage() == null
                    ? "CVE dataset synchronization failed"
                    : exception.getMessage();
            database.recordSyncFailure(message);
            LOGGER.error("CVE dataset synchronization failed", exception);
        } finally {
            running.set(false);
        }
    }

    private void ensureHistoryAvailable(SyncState state, Instant since, DeltaLog deltaLog) {
        if (state.lastSuccessfulSyncAt() != null
                && deltaLog.oldestEntry() != null
                && since.isBefore(deltaLog.oldestEntry())) {
            throw new DatasetException(
                    "CVE change log no longer covers the last successful sync window. "
                            + "Last sync: " + state.lastSuccessfulSyncAt()
                            + ", oldest available entry: " + deltaLog.oldestEntry()
            );
        }
    }

    private List<FetchedRecord> fetchRecords(List<ChangedRecord> changes) {
        List<CompletableFuture<FetchedRecord>> futures = changes.stream()
                .map(change -> CompletableFuture.supplyAsync(
                        () -> datasetClient.fetchRecord(change),
                        recordFetchExecutor
                ))
                .toList();

        CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).join();
        return futures.stream().map(CompletableFuture::join).toList();
    }

    private boolean wasPublishedSince(Instant publishedAt, Instant since) {
        return publishedAt != null && !publishedAt.isBefore(since);
    }
}
