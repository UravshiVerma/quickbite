package com.quickbite.auth.service;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import com.quickbite.auth.entity.Role;
import com.quickbite.auth.entity.User;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Test;


import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private static final String SECRET = "test-secret-key-that-is-at-least-32-bytes-long!!";

    private User sampleUser() {
        User user = new User();
        user.setId(42L);
        user.setEmail("urvashi@example.com");
        user.setRole(Role.CUSTOMER);
        return user;
    }

    @Test
    void generatedTokenContainsExpectedClaims() {
        JwtService service = new JwtService(SECRET, 15);

        String token = service.generateAccessToken(sampleUser());
        Claims claims = service.parse(token);

        assertEquals("42", claims.getSubject());
        assertEquals("urvashi@example.com", claims.get("email", String.class));
        assertEquals("CUSTOMER", claims.get("role", String.class));
    }

    @Test
    void validTokenIsAccepted() {
        JwtService service = new JwtService(SECRET, 15);
        assertTrue(service.isValid(service.generateAccessToken(sampleUser())));
    }

    @Test
    void tamperedTokenIsRejected() {
        JwtService service = new JwtService(SECRET, 15);
        String token = service.generateAccessToken(sampleUser());

        String[] parts = token.split("\\.");
        String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        String forgedJson = payloadJson.replace("CUSTOMER", "ADMIN");
        String forgedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(forgedJson.getBytes(StandardCharsets.UTF_8));

        String tampered = parts[0] + "." + forgedPayload + "." + parts[2];

        assertFalse(service.isValid(tampered));
    }

    @Test
    void tokenSignedWithDifferentSecretIsRejected() {
        JwtService other = new JwtService("another-secret-key-that-is-also-32-bytes-long!!", 15);
        JwtService service = new JwtService(SECRET, 15);
        assertFalse(service.isValid(other.generateAccessToken(sampleUser())));
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService service = new JwtService(SECRET, -1);
        assertFalse(service.isValid(service.generateAccessToken(sampleUser())));
    }

    @Test
    void garbageStringIsRejected() {
        JwtService service = new JwtService(SECRET, 15);
        assertFalse(service.isValid("not-a-jwt"));
    }
}