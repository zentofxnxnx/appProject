package ru.zentofxnx.config;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class JwtTokenService {
    private final JwtEncoder jwtEncoder;
    private final JdbcTemplate jdbcTemplate;
    private final Duration accessTokenTtl;

    public JwtTokenService(
            JwtEncoder jwtEncoder,
            JdbcTemplate jdbcTemplate,
            @Value("${security.jwt.access-token-ttl:PT30M}") Duration accessTokenTtl
    ) {
        this.jwtEncoder = jwtEncoder;
        this.jdbcTemplate = jdbcTemplate;
        this.accessTokenTtl = accessTokenTtl;
    }

    public Token create(Authentication authentication) {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plus(accessTokenTtl);
        Long credentialVersion = jdbcTemplate.queryForObject(
                "SELECT credential_version FROM users WHERE username = ?",
                Long.class,
                authentication.getName()
        );
        if (credentialVersion == null) {
            throw new IllegalStateException("Could not load credential version for authenticated user");
        }
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("cve-backend")
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .subject(authentication.getName())
                .id(UUID.randomUUID().toString())
                .claim("credential_version", credentialVersion)
                .build();
        String value = jwtEncoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).build(),
                claims
        )).getTokenValue();
        return new Token(value, expiresAt);
    }

    public record Token(String value, Instant expiresAt) {
    }
}
