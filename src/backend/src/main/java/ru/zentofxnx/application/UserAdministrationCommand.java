package ru.zentofxnx.application;

import java.io.Console;
import java.util.Arrays;
import java.util.List;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class UserAdministrationCommand implements ApplicationRunner {
    private final UserAdministrationService userAdministrationService;

    public UserAdministrationCommand(UserAdministrationService userAdministrationService) {
        this.userAdministrationService = userAdministrationService;
    }

    @Override
    public void run(ApplicationArguments arguments) {
        List<String> args = arguments.getNonOptionArgs();
        if (args.isEmpty() || !"user".equals(args.get(0))) {
            return;
        }
        if (args.size() < 2) {
            throw usageError();
        }

        switch (args.get(1)) {
            case "create" -> create(args);
            case "list" -> list(args);
            case "set-role" -> setRole(args);
            case "set-password" -> setPassword(args);
            case "delete" -> delete(args);
            default -> throw usageError();
        }
    }

    private void create(List<String> args) {
        requireSize(args, 4);
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException("User creation requires an interactive terminal");
        }

        char[] password = readConfirmedPassword(console);
        try {
            userAdministrationService.createUser(args.get(2), args.get(3), java.nio.CharBuffer.wrap(password));
            System.out.println("User created: " + args.get(2));
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private char[] readConfirmedPassword(Console console) {
        while (true) {
            char[] password = console.readPassword(
                    "New password (min. %d characters): ",
                    UserAdministrationService.MIN_PASSWORD_LENGTH
            );
            if (password == null) {
                throw new IllegalStateException("Password input was cancelled");
            }
            if (password.length < UserAdministrationService.MIN_PASSWORD_LENGTH) {
                Arrays.fill(password, '\0');
                console.printf(
                        "Password must contain at least %d characters. Try again.%n",
                        UserAdministrationService.MIN_PASSWORD_LENGTH
                );
                continue;
            }

            char[] confirmation = console.readPassword("Confirm password: ");
            if (confirmation == null) {
                Arrays.fill(password, '\0');
                throw new IllegalStateException("Password confirmation was cancelled");
            }
            if (Arrays.equals(password, confirmation)) {
                Arrays.fill(confirmation, '\0');
                return password;
            }

            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            console.printf("Passwords do not match. Try again.%n");
        }
    }

    private void list(List<String> args) {
        requireSize(args, 2);
        userAdministrationService.listUsers().forEach(user -> System.out.printf(
                "%s enabled=%s roles=%s%n",
                user.username(),
                user.enabled(),
                String.join(",", user.roles())
        ));
    }

    private void setRole(List<String> args) {
        requireSize(args, 4);
        userAdministrationService.changeRole(args.get(2), args.get(3));
        System.out.println("Role updated for user: " + args.get(2));
    }

    private void setPassword(List<String> args) {
        requireSize(args, 3);
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException("Password reset requires an interactive terminal");
        }

        char[] password = readConfirmedPassword(console);
        try {
            userAdministrationService.changePassword(args.get(2), java.nio.CharBuffer.wrap(password));
            System.out.println("Password updated for user: " + args.get(2));
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void delete(List<String> args) {
        requireSize(args, 3);
        userAdministrationService.deleteUser(args.get(2));
        System.out.println("User deleted: " + args.get(2));
    }

    private void requireSize(List<String> args, int expectedSize) {
        if (args.size() != expectedSize) {
            throw usageError();
        }
    }

    private IllegalArgumentException usageError() {
        return new IllegalArgumentException("""
                Usage:
                  user create <username> <ADMIN|USER>
                  user list
                  user set-role <username> <ADMIN|USER>
                  user set-password <username>
                  user delete <username>
                """);
    }
}
