package ru.zentofxnx.domain.model;

import java.util.List;

public record Page(
        List<Record> records,
        int page,
        int size,
        long totalElements,
        boolean hasNext
) {
}
