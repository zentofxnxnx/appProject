package ru.zentofxnx.api;

import java.util.List;

public record PageResponse(
        List<RecordResponse> records,
        int page,
        int size,
        long totalElements,
        boolean hasNext
) {
}
