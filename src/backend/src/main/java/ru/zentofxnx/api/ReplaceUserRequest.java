package ru.zentofxnx.api;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ReplaceUserRequest(
        @NotBlank @Size(min = 12) String password,
        @NotBlank String role
) {
}
