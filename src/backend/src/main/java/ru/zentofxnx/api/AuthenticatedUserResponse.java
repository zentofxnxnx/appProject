package ru.zentofxnx.api;

import java.util.List;

public record AuthenticatedUserResponse(String username, List<String> roles) {
}
