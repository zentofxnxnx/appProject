package ru.zentofxnx.domain.port;

import java.util.List;
import ru.zentofxnx.domain.model.Record;

public interface RecordSource {
    Record getById(String id);

    List<Record> getByIds(List<String> ids);
}
