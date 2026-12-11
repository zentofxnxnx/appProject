package ru.zentofxnx.application;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.UserDetailsManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UserAdministrationService {
    public static final int MIN_PASSWORD_LENGTH = 12;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("[a-zA-Z0-9][a-zA-Z0-9._-]{2,49}");

    private final UserDetailsManager userDetailsManager;
    private final PasswordEncoder passwordEncoder;
    private final JdbcTemplate jdbcTemplate;

    public UserAdministrationService(
            UserDetailsManager userDetailsManager,
            PasswordEncoder passwordEncoder,
            JdbcTemplate jdbcTemplate
    ) {
        this.userDetailsManager = userDetailsManager;
        this.passwordEncoder = passwordEncoder;
        this.jdbcTemplate = jdbcTemplate;
    }

    public void createUser(String username, String roleName, CharSequence password) {
        validateUsername(username);
        UserRole role = UserRole.from(roleName);
        validatePassword(password);
        if (userDetailsManager.userExists(username)) {
            throw new IllegalArgumentException("User already exists: " + username);
        }

        userDetailsManager.createUser(buildUser(username, role, password));
    }

    @Transactional
    public boolean upsertUser(String username, String roleName, CharSequence password) {
        validateUsername(username);
        UserRole role = UserRole.from(roleName);
        validatePassword(password);

        if (!userDetailsManager.userExists(username)) {
            userDetailsManager.createUser(buildUser(username, role, password));
            return true;
        }

        UserDetails existingUser = userDetailsManager.loadUserByUsername(username);
        if (hasRole(existingUser, UserRole.ADMIN) && role != UserRole.ADMIN) {
            ensureAnotherAdminExists();
        }
        userDetailsManager.updateUser(buildUser(username, role, password));
        incrementCredentialVersion(username);
        return false;
    }

    public List<UserSummary> listUsers() {
        return jdbcTemplate.query(
                """
                SELECT u.username, u.enabled, a.authority
                FROM users u
                LEFT JOIN authorities a ON a.username = u.username
                ORDER BY u.username, a.authority
                """,
                resultSet -> {
                    List<UserSummary> users = new ArrayList<>();
                    String currentUsername = null;
                    boolean enabled = false;
                    List<String> roles = new ArrayList<>();
                    while (resultSet.next()) {
                        String username = resultSet.getString("username");
                        if (!username.equals(currentUsername)) {
                            if (currentUsername != null) {
                                users.add(new UserSummary(currentUsername, enabled, List.copyOf(roles)));
                            }
                            currentUsername = username;
                            enabled = resultSet.getBoolean("enabled");
                            roles = new ArrayList<>();
                        }
                        String authority = resultSet.getString("authority");
                        if (authority != null) {
                            roles.add(authority.substring("ROLE_".length()));
                        }
                    }
                    if (currentUsername != null) {
                        users.add(new UserSummary(currentUsername, enabled, List.copyOf(roles)));
                    }
                    return List.copyOf(users);
                }
        );
    }

    public void changeRole(String username, String roleName) {
        validateUsername(username);
        UserRole role = UserRole.from(roleName);
        UserDetails existingUser = userDetailsManager.loadUserByUsername(username);
        if (hasRole(existingUser, UserRole.ADMIN) && role != UserRole.ADMIN) {
            ensureAnotherAdminExists();
        }

        userDetailsManager.updateUser(User.withUserDetails(existingUser)
                .authorities(role.authority())
                .build());
    }

    @Transactional
    public void changePassword(String username, CharSequence password) {
        validateUsername(username);
        validatePassword(password);
        UserDetails existingUser = userDetailsManager.loadUserByUsername(username);
        userDetailsManager.updateUser(User.withUserDetails(existingUser)
                .password(passwordEncoder.encode(password))
                .build());
        incrementCredentialVersion(username);
    }

    public void deleteUser(String username) {
        validateUsername(username);
        UserDetails existingUser = userDetailsManager.loadUserByUsername(username);
        if (hasRole(existingUser, UserRole.ADMIN)) {
            ensureAnotherAdminExists();
        }
        userDetailsManager.deleteUser(username);
    }

    private void ensureAnotherAdminExists() {
        Integer adminCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM authorities WHERE authority = ?",
                Integer.class,
                UserRole.ADMIN.authority()
        );
        if (adminCount == null || adminCount <= 1) {
            throw new IllegalStateException("Cannot remove or demote the last ADMIN user");
        }
    }

    private boolean hasRole(UserDetails user, UserRole role) {
        return user.getAuthorities().stream()
                .anyMatch(authority -> authority.getAuthority().equals(role.authority()));
    }

    private void incrementCredentialVersion(String username) {
        int updatedRows = jdbcTemplate.update(
                "UPDATE users SET credential_version = credential_version + 1 WHERE username = ?",
                username
        );
        if (updatedRows != 1) {
            throw new IllegalStateException("Could not update credential version for user: " + username);
        }
    }

    private UserDetails buildUser(String username, UserRole role, CharSequence password) {
        return User.withUsername(username)
                .password(passwordEncoder.encode(password))
                .authorities(role.authority())
                .build();
    }

    private void validatePassword(CharSequence password) {
        if (password == null || password.length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException(
                    "Password must contain at least " + MIN_PASSWORD_LENGTH + " characters"
            );
        }
    }

    private void validateUsername(String username) {
        if (username == null || !USERNAME_PATTERN.matcher(username).matches()) {
            throw new IllegalArgumentException(
                    "Username must be 3-50 characters and contain only letters, digits, '.', '_' or '-'"
            );
        }
    }

    public record UserSummary(String username, boolean enabled, List<String> roles) {
    }
}
