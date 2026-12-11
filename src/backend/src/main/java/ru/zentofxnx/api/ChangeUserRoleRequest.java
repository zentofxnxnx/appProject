package ru.zentofxnx.api;

import jakarta.validation.constraints.NotBlank;

public record ChangeUserRoleRequest(@NotBlank String role) {
}
