package ru.zentofxnx.domain.port;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import ru.zentofxnx.domain.model.Record;

public interface DatasetPort {
    DeltaLog fetchDeltaLog(String etag, Instant since, boolean initialSync);

    FetchedRecord fetchRecord(ChangedRecord change);

    record DeltaLog(boolean notModified, String etag, Instant oldestEntry, List<ChangedRecord> changes) {
    }

    record ChangedRecord(String id, URI source, boolean newRecord) {
    }

    record FetchedRecord(ChangedRecord change, String state, Instant publishedAt, Record record) {
    }
}
