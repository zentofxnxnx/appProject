package ru.zentofxnx.api;

import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import ru.zentofxnx.application.UserAdministrationService;
import ru.zentofxnx.application.UserRole;

@RestController
@RequestMapping("/api/v1/admin/users")
public class AdminUserController {
    private final UserAdministrationService userAdministrationService;

    public AdminUserController(UserAdministrationService userAdministrationService) {
        this.userAdministrationService = userAdministrationService;
    }

    @GetMapping
    public List<UserAdministrationService.UserSummary> listUsers() {
        return userAdministrationService.listUsers();
    }

    @PostMapping
    public ResponseEntity<UserAdministrationService.UserSummary> createUser(
            @Valid @RequestBody CreateUserRequest request
    ) {
        userAdministrationService.createUser(request.username(), request.role(), request.password());
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(summary(request.username(), request.role()));
    }

    @PutMapping("/{username}")
    public ResponseEntity<UserAdministrationService.UserSummary> replaceUser(
            @PathVariable String username,
            @Valid @RequestBody ReplaceUserRequest request
    ) {
        boolean created = userAdministrationService.upsertUser(
                username,
                request.role(),
                request.password()
        );
        HttpStatus status = created ? HttpStatus.CREATED : HttpStatus.OK;
        return ResponseEntity.status(status).body(summary(username, request.role()));
    }

    @PatchMapping("/{username}/role")
    public ResponseEntity<Void> changeRole(
            @PathVariable String username,
            @Valid @RequestBody ChangeUserRoleRequest request
    ) {
        userAdministrationService.changeRole(username, request.role());
        return ResponseEntity.noContent().build();
    }

    @PatchMapping("/{username}/password")
    public ResponseEntity<Void> changePassword(
            @PathVariable String username,
            @Valid @RequestBody ChangeUserPasswordRequest request
    ) {
        userAdministrationService.changePassword(username, request.password());
        return ResponseEntity.noContent().build();
    }

    @DeleteMapping("/{username}")
    public ResponseEntity<Void> deleteUser(@PathVariable String username) {
        userAdministrationService.deleteUser(username);
        return ResponseEntity.noContent().build();
    }

    private UserAdministrationService.UserSummary summary(String username, String roleName) {
        return new UserAdministrationService.UserSummary(
                username,
                true,
                java.util.List.of(UserRole.from(roleName).name())
        );
    }
}
