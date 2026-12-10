package ru.zentofxnx.api;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangeUserPasswordRequest(@NotBlank @Size(min = 12) String password) {
}
