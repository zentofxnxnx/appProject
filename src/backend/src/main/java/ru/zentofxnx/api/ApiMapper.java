package ru.zentofxnx.api;

import java.util.List;
import ru.zentofxnx.domain.model.Page;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.model.SyncStatus;

final class ApiMapper {
    private ApiMapper() {
    }

    static RecordResponse toResponse(Record record) {
        return new RecordResponse(
                record.id(),
                record.title(),
                record.summary(),
                record.severity(),
                record.cvssScore(),
                record.date(),
                record.publishedAt(),
                record.affected(),
                record.sourceUrl()
        );
    }

    static PageResponse toResponse(Page page) {
        List<RecordResponse> records = page.records().stream()
                .map(ApiMapper::toResponse)
                .toList();
        return new PageResponse(
                records,
                page.page(),
                page.size(),
                page.totalElements(),
                page.hasNext()
        );
    }

    static SyncStatusResponse toResponse(SyncStatus status) {
        return new SyncStatusResponse(
                status.running(),
                status.lastSuccessfulSyncAt(),
                status.lastError(),
                status.lastSyncRecordCount()
        );
    }
}
