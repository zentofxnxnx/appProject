package ru.zentofxnx.application;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.springframework.stereotype.Service;
import ru.zentofxnx.domain.model.Page;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.model.SyncStatus;
import ru.zentofxnx.domain.port.CatalogRepository;
import ru.zentofxnx.domain.port.RecordSource;

@Service
public class ApplicationService {
    private static final List<String> SUPPORTED_SEVERITIES =
            List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE");
    private static final List<String> SUPPORTED_SORTS =
            List.of("cvss_desc", "cvss_asc", "date_desc", "published_at_desc");

    private final CatalogRepository catalog;
    private final RecordSource recordSource;
    private final SyncService syncService;

    public ApplicationService(
            CatalogRepository catalog,
            RecordSource recordSource,
            SyncService syncService
    ) {
        this.catalog = catalog;
        this.recordSource = recordSource;
        this.syncService = syncService;
    }

    public Record getById(String rawId) {
        syncService.requestSyncIfDue();
        String id = rawId.toUpperCase(Locale.ROOT);
        Optional<Record> storedRecord = catalog.findById(id);
        if (storedRecord.isPresent()) {
            return storedRecord.get();
        }

        Record fetchedRecord = recordSource.getById(id);
        catalog.saveRecord(fetchedRecord);
        return fetchedRecord;
    }

    public List<Record> getByIds(List<String> ids) {
        syncService.requestSyncIfDue();
        return recordSource.getByIds(ids);
    }

    public Page getPage(
            int page,
            int size,
            String query,
            String severity,
            String sort
    ) {
        if (page < 0 || size < 1 || size > 200) {
            throw new IllegalArgumentException("page must be non-negative and size must be between 1 and 200");
        }

        String normalizedSeverity = normalizeSeverity(severity);
        String normalizedSort = normalizeSort(sort);
        syncService.requestSyncIfDue();

        long totalElements = catalog.count(query, normalizedSeverity);
        List<Record> records = catalog.findPage(
                query,
                normalizedSeverity,
                normalizedSort,
                page,
                size
        );
        return new Page(
                records,
                page,
                size,
                totalElements,
                (long) (page + 1) * size < totalElements
        );
    }

    public SyncStatus getSyncStatus() {
        return syncService.getStatus();
    }

    private String normalizeSeverity(String severity) {
        if (severity == null || severity.isBlank()) {
            return null;
        }
        String normalized = severity.toUpperCase(Locale.ROOT);
        if (!SUPPORTED_SEVERITIES.contains(normalized)) {
            throw new IllegalArgumentException("Unsupported severity: " + severity);
        }
        return normalized;
    }

    private String normalizeSort(String sort) {
        String normalized = sort.toLowerCase(Locale.ROOT);
        if (!SUPPORTED_SORTS.contains(normalized)) {
            throw new IllegalArgumentException("Unsupported sort order: " + sort);
        }
        return normalized;
    }
}
