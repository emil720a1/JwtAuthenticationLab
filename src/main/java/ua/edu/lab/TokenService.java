package ua.edu.lab;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import javax.crypto.SecretKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

/** Видає та перевіряє підписані короткоживучі JWT. */
public final class TokenService {
    static final Duration TOKEN_LIFETIME = Duration.ofMinutes(2);
    private static final String ISSUER = "jwt-auth-lab";
    private final SecretKey key;

    public TokenService(SecretKey key) {
        this.key = key;
    }

    public String issue(String username) {
        return issueAt(username, Instant.now());
    }

    String issueAt(String username, Instant now) {
        return Jwts.builder()
                .issuer(ISSUER)
                .subject(username)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(TOKEN_LIFETIME)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    public Claims verify(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(key)
                .requireIssuer(ISSUER)
                .build()
                .parseSignedClaims(token)
                .getPayload();
        if (claims.getExpiration() == null || claims.getSubject() == null
                || claims.getSubject().isBlank()) {
            throw new IllegalArgumentException("Токен не містить потрібних даних");
        }
        return claims;
    }
}
