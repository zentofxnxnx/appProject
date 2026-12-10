package ru.zentofxnx.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import ru.zentofxnx.domain.model.Record;
import ru.zentofxnx.domain.port.CatalogRepository;
import ru.zentofxnx.domain.port.RecordSource;

class ApplicationServiceTest {
    private final CatalogRepository catalog = mock(CatalogRepository.class);
    private final RecordSource recordSource = mock(RecordSource.class);
    private final SyncService syncService = mock(SyncService.class);
    private final ApplicationService service =
            new ApplicationService(catalog, recordSource, syncService);

    @Test
    void normalizesFiltersAndRequestsSyncBeforeReadingTheCatalog() {
        var record = new Record(
                "CVE-2026-12345",
                "Sample",
                "Description",
                "HIGH",
                8.1,
                LocalDate.parse("2026-12-01"),
                Instant.parse("2026-12-01T10:15:00Z"),
                "Example Product",
                "https://www.cve.org/CVERecord?id=CVE-2026-12345"
        );
        when(catalog.count("log4j", "HIGH")).thenReturn(1L);
        when(catalog.findPage("log4j", "HIGH", "published_at_desc", 0, 10))
                .thenReturn(List.of(record));

        var page = service.getPage(0, 10, "log4j", "high", "PUBLISHED_AT_DESC");

        assertThat(page.records()).containsExactly(record);
        assertThat(page.totalElements()).isEqualTo(1);
        assertThat(page.hasNext()).isFalse();
        verify(syncService).requestSyncIfDue();
    }

    @Test
    void rejectsUnsupportedSortBeforeAccessingDependencies() {
        assertThatThrownBy(() -> service.getPage(0, 10, null, null, "unsupported"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unsupported sort order");

        verifyNoInteractions(catalog, recordSource, syncService);
    }
}
