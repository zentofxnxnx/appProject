package ru.zentofxnx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.provisioning.UserDetailsManager;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import ru.zentofxnx.application.SyncService;
import ru.zentofxnx.application.UserAdministrationService;
import ru.zentofxnx.domain.model.SyncStatus;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:rbac-integration;DB_CLOSE_DELAY=-1",
        "security.jwt.secret=integration-test-jwt-signing-secret-32-bytes-minimum"
})
@AutoConfigureMockMvc
class RbacIntegrationTest {
    private static final String PASSWORD = "test-password-123";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private UserDetailsManager userDetailsManager;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private UserAdministrationService userAdministrationService;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private SyncService syncService;

    @BeforeEach
    void setUp() {
        jdbcTemplate.update("DELETE FROM authorities");
        jdbcTemplate.update("DELETE FROM users");
        userDetailsManager.createUser(User.withUsername("user")
                .password(passwordEncoder.encode(PASSWORD))
                .roles("USER")
                .build());
        userDetailsManager.createUser(User.withUsername("admin")
                .password(passwordEncoder.encode(PASSWORD))
                .roles("ADMIN")
                .build());
    }

    @Test
    void userCanReadCvesButCannotReadAdminSyncStatus() throws Exception {
        String token = login("user");
        mockMvc.perform(get("/api/v1/cves").param("size", "1")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/cves/sync/status")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCanReadSyncStatusAndAnonymousRequestsAreRejected() throws Exception {
        org.mockito.Mockito.when(syncService.getStatus())
                .thenReturn(new SyncStatus(false, null, null, 0));

        String token = login("admin");
        mockMvc.perform(get("/api/v1/cves/sync/status")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/cves"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginRejectsIncorrectCredentials() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "user",
                                "password", "incorrect-password"
                        ))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedUserCanCheckTheirAccountAndRole() throws Exception {
        String token = login("user");
        MvcResult result = mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();

        assertThat(objectMapper.readTree(result.getResponse().getContentAsString())
                .get("username").asText()).isEqualTo("user");
        assertThat(objectMapper.readTree(result.getResponse().getContentAsString())
                .get("roles").get(0).asText()).isEqualTo("USER");
    }

    @Test
    void tokenIsRejectedAfterItsUserIsDeleted() throws Exception {
        String token = login("user");
        userDetailsManager.deleteUser("user");

        mockMvc.perform(get("/api/v1/cves")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokenUsesTheUsersCurrentRoleAfterRoleChanges() throws Exception {
        String token = login("admin");
        userDetailsManager.createUser(User.withUsername("second.admin")
                .password(passwordEncoder.encode(PASSWORD))
                .roles("ADMIN")
                .build());
        userAdministrationService.changeRole("admin", "USER");

        mockMvc.perform(get("/api/v1/cves/sync/status")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void tokenSignatureCannotBeValidatedAfterSigningSecretChanges() throws Exception {
        String token = login("user");
        JwtDecoder rotatedDecoder = NimbusJwtDecoder.withSecretKey(new SecretKeySpec(
                        "rotated-signing-secret-with-32-bytes-minimum"
                                .getBytes(StandardCharsets.UTF_8),
                        "HmacSHA256"
                ))
                .macAlgorithm(MacAlgorithm.HS256)
                .build();

        assertThatThrownBy(() -> rotatedDecoder.decode(token))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void onlyAdminCanCreateUsersThroughApi() throws Exception {
        String request = objectMapper.writeValueAsString(Map.of(
                "username", "api.user",
                "password", "long-enough-password",
                "role", "USER"
        ));
        String userToken = login("user");
        String adminToken = login("admin");

        mockMvc.perform(post("/api/v1/admin/users")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/admin/users")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isCreated());

        assertThat(userDetailsManager.loadUserByUsername("api.user").getAuthorities())
                .extracting("authority")
                .containsExactly("ROLE_USER");
    }

    @Test
    void onlyAdminCanListUsersAndChangeRolesThroughApi() throws Exception {
        String userToken = login("user");
        String adminToken = login("admin");

        mockMvc.perform(get("/api/v1/admin/users")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());

        MvcResult result = mockMvc.perform(get("/api/v1/admin/users")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(objectMapper.readTree(result.getResponse().getContentAsString())
                .findValuesAsText("username"))
                .contains("user", "admin");

        mockMvc.perform(patch("/api/v1/admin/users/user/role")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("role", "ADMIN"))))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/admin/users/user/role")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("role", "ADMIN"))))
                .andExpect(status().isNoContent());

        assertThat(userDetailsManager.loadUserByUsername("user").getAuthorities())
                .extracting("authority")
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    void onlyAdminCanChangePasswordWithoutChangingUsersRole() throws Exception {
        String userToken = login("user");
        String adminToken = login("admin");
        String newPassword = "new-password-for-user";
        String request = objectMapper.writeValueAsString(Map.of("password", newPassword));

        mockMvc.perform(patch("/api/v1/admin/users/user/password")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/admin/users/user/password")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isNoContent());

        assertThat(userDetailsManager.loadUserByUsername("user").getAuthorities())
                .extracting("authority")
                .containsExactly("ROLE_USER");
        mockMvc.perform(get("/api/v1/cves")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "user",
                                "password", PASSWORD
                        ))))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "user",
                                "password", newPassword
                        ))))
                .andExpect(status().isOk());
    }

    @Test
    void adminCanOverwriteExistingUsersPasswordAndRole() throws Exception {
        String adminToken = login("admin");
        String newPassword = "replaced-user-password-123";
        String request = objectMapper.writeValueAsString(Map.of(
                "password", newPassword,
                "role", "ADMIN"
        ));

        mockMvc.perform(put("/api/v1/admin/users/user")
                        .header("Authorization", "Bearer " + login("user"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/api/v1/admin/users/user")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isOk());

        assertThat(userDetailsManager.loadUserByUsername("user").getAuthorities())
                .extracting("authority")
                .containsExactly("ROLE_ADMIN");
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "user",
                                "password", PASSWORD
                        ))))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "user",
                                "password", newPassword
                        ))))
                .andExpect(status().isOk());
    }

    @Test
    void onlyAdminCanDeleteUsersAndTheirTokensAreRevoked() throws Exception {
        String userToken = login("user");
        String adminToken = login("admin");

        mockMvc.perform(delete("/api/v1/admin/users/user")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/v1/admin/users/user")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isNoContent());

        assertThat(userDetailsManager.userExists("user")).isFalse();
        mockMvc.perform(get("/api/v1/cves")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void deletingTheLastAdminThroughApiReturnsConflict() throws Exception {
        mockMvc.perform(delete("/api/v1/admin/users/admin")
                        .header("Authorization", "Bearer " + login("admin")))
                .andExpect(status().isConflict());
    }

    @Test
    void terminalUserOperationsCreateChangeListAndDeleteAccounts() {
        userAdministrationService.createUser("new.user", "USER", PASSWORD);
        assertThat(userDetailsManager.loadUserByUsername("new.user").getAuthorities())
                .extracting("authority")
                .containsExactly("ROLE_USER");

        userAdministrationService.changeRole("new.user", "ADMIN");
        assertThat(userAdministrationService.listUsers())
                .anySatisfy(user -> {
                    assertThat(user.username()).isEqualTo("new.user");
                    assertThat(user.roles()).containsExactly("ADMIN");
                });

        userAdministrationService.deleteUser("new.user");
        assertThat(userDetailsManager.userExists("new.user")).isFalse();
    }

    @Test
    void rejectsPasswordsShorterThanTheDocumentedMinimum() {
        assertThatThrownBy(() -> userAdministrationService.createUser("short.pass", "USER", "too-short"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("at least 12 characters");
    }

    @Test
    void cannotDeleteOrDemoteTheLastAdmin() {
        assertThatThrownBy(() -> userAdministrationService.deleteUser("admin"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("last ADMIN");
        assertThatThrownBy(() -> userAdministrationService.changeRole("admin", "USER"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("last ADMIN");
    }

    private String login(String username) throws Exception {
        return login(username, PASSWORD);
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "password", password
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("accessToken")
                .asText();
    }
}
