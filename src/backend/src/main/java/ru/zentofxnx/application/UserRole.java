package ru.zentofxnx.application;

import java.util.Locale;

public enum UserRole {
    ADMIN,
    USER;

    public static UserRole from(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Role must be ADMIN or USER");
        }
        try {
            return UserRole.valueOf(value.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("Role must be ADMIN or USER", exception);
        }
    }

    public String authority() {
        return "ROLE_" + name();
    }
}
