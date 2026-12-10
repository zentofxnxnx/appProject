package ru.zentofxnx;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import ru.zentofxnx.api.Controller;
import ru.zentofxnx.application.ApplicationService;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:cve-architecture;DB_CLOSE_DELAY=-1")
class ArchitectureWiringTest {
    @Autowired
    private Controller controller;

    @Autowired
    private ApplicationService applicationService;

    @Test
    void wiresApiToApplicationLayer() {
        assertThat(controller).isNotNull();
        assertThat(applicationService).isNotNull();
    }
}
