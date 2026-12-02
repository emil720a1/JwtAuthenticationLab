package ua.edu.lab;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.Test;
import javax.crypto.SecretKey;
import java.time.Duration;
import java.time.Instant;
import static org.junit.jupiter.api.Assertions.*;

class TokenServiceTest {
    private final SecretKey key = Jwts.SIG.HS256.key().build();
    private final TokenService service = new TokenService(key);

    @Test
    void validTokenContainsIdentityAndExpiresInTwoMinutes() {
        var claims = service.verify(service.issue("student"));
        assertEquals("student", claims.getSubject());
        assertEquals(Duration.ofMinutes(2), Duration.between(
                claims.getIssuedAt().toInstant(), claims.getExpiration().toInstant()));
    }

    @Test
    void modifiedPayloadIsRejected() {
        String[] parts = service.issue("student").split("\\.");
        String changedPayload = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"attacker\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThrows(JwtException.class,
                () -> service.verify(parts[0] + "." + changedPayload + "." + parts[2]));
    }

    @Test
    void expiredTokenIsRejected() {
        String expired = service.issueAt("student", Instant.now().minus(Duration.ofMinutes(3)));
        assertThrows(ExpiredJwtException.class, () -> service.verify(expired));
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() {
        TokenService other = new TokenService(Jwts.SIG.HS256.key().build());
        assertThrows(JwtException.class, () -> service.verify(other.issue("student")));
    }
}
