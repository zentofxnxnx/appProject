package ru.zentofxnx;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import ru.zentofxnx.application.UserAdministrationCommand;

class UserCommandContextTest {
    @Test
    void nonWebCommandContextDoesNotRequireJwtOrAuthenticationConfiguration() {
        try (var context = new org.springframework.boot.builder.SpringApplicationBuilder(BackendApplication.class)
                .web(WebApplicationType.NONE)
                .properties(
                        "spring.main.banner-mode=off",
                        "logging.level.root=off"
                )
                .run(
                        "--spring.datasource.url=jdbc:h2:mem:user-command-context;DB_CLOSE_DELAY=-1",
                        "--security.jwt.secret="
                )) {
            assertThat(context.getBean(UserAdministrationCommand.class)).isNotNull();
        }
    }
}
