package ru.zentofxnx.application.exception;

public class NotFoundException extends RuntimeException {
    public NotFoundException(String cveId) {
        super("CVE record not found: " + cveId);
    }
}
