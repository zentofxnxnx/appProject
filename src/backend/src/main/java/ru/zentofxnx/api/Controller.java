package ru.zentofxnx.api;

import jakarta.validation.constraints.Size;
import java.util.List;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import ru.zentofxnx.application.ApplicationService;

@Validated
@RestController
@RequestMapping("/api/v1/cves")
public class Controller {
    private final ApplicationService cveService;

    public Controller(ApplicationService cveService) {
        this.cveService = cveService;
    }

    @GetMapping("/{id}")
    public RecordResponse getById(@PathVariable String id) {
        return ApiMapper.toResponse(cveService.getById(id));
    }

    @GetMapping(params = "ids")
    public List<RecordResponse> getByIds(
            @RequestParam @Size(min = 1, max = 20) List<String> ids
    ) {
        return cveService.getByIds(ids).stream()
                .map(ApiMapper::toResponse)
                .toList();
    }

    @GetMapping(params = "!ids")
    public PageResponse getPage(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "100") int size,
            @RequestParam(required = false) @Size(max = 200) String query,
            @RequestParam(required = false) String severity,
            @RequestParam(defaultValue = "published_at_desc") String sort
    ) {
        return ApiMapper.toResponse(
                cveService.getPage(page, size, query, severity, sort)
        );
    }

    @GetMapping("/sync/status")
    public SyncStatusResponse getSyncStatus() {
        return ApiMapper.toResponse(cveService.getSyncStatus());
    }
}
