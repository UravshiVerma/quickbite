package com.quickbite.auth.service;

import com.quickbite.auth.dto.LoginRequest;
import com.quickbite.auth.dto.LoginResponse;
import com.quickbite.auth.dto.RegisterRequest;
import com.quickbite.auth.dto.UserResponse;
import com.quickbite.auth.entity.Role;
import com.quickbite.auth.entity.User;
import com.quickbite.auth.exception.EmailAlreadyExistsException;
import com.quickbite.auth.exception.InvalidCredentialsException;
import com.quickbite.auth.exception.InvalidRegistrationException;
import com.quickbite.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @Mock
    private RefreshTokenService refreshTokenService;

    @InjectMocks
    private AuthService authService;

    // ---------- register ----------

    @Test
    void registerHashesPasswordAndNormalizesEmail() {
        RegisterRequest request =
                new RegisterRequest("  Urvashi ", "URVASHI@Example.com", "Test@1234", Role.CUSTOMER);

        when(userRepository.existsByEmail("urvashi@example.com")).thenReturn(false);
        when(passwordEncoder.encode("Test@1234")).thenReturn("hashed-password");
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> {
            User u = invocation.getArgument(0);
            u.setId(1L);
            u.setCreatedAt(LocalDateTime.now());
            return u;
        });

        UserResponse response = authService.register(request);

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        User savedUser = captor.getValue();

        assertEquals("urvashi@example.com", savedUser.getEmail());
        assertEquals("Urvashi", savedUser.getName());
        assertEquals("hashed-password", savedUser.getPasswordHash());
        assertNotEquals("Test@1234", savedUser.getPasswordHash());
        assertEquals(Role.CUSTOMER, savedUser.getRole());

        assertEquals(1L, response.id());
        assertEquals("urvashi@example.com", response.email());
    }

    @Test
    void registerThrowsWhenEmailAlreadyExists() {
        RegisterRequest request =
                new RegisterRequest("Urvashi", "urvashi@example.com", "Test@1234", Role.CUSTOMER);
        when(userRepository.existsByEmail("urvashi@example.com")).thenReturn(true);

        assertThrows(EmailAlreadyExistsException.class, () -> authService.register(request));

        verify(userRepository, never()).save(any());
    }

    @Test
    void registerRejectsAdminRole() {
        RegisterRequest request =
                new RegisterRequest("Hacker", "hacker@example.com", "Test@1234", Role.ADMIN);

        assertThrows(InvalidRegistrationException.class, () -> authService.register(request));

        verifyNoInteractions(userRepository);
    }

    // ---------- login ----------

    @Test
    void loginReturnsTokenForValidCredentials() {
        User user = existingUser();
        LoginRequest request = new LoginRequest("URVASHI@example.com", "Test@1234");

        when(userRepository.findByEmail("urvashi@example.com")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("Test@1234", "hashed-password")).thenReturn(true);
        when(jwtService.generateAccessToken(user)).thenReturn("jwt-token");
        when(jwtService.getAccessTokenSeconds()).thenReturn(900L);
        when(refreshTokenService.issue(1L)).thenReturn("refresh-token");

        LoginResponse response = authService.login(request);

        assertEquals("jwt-token", response.accessToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(900L, response.expiresInSeconds());
        assertEquals("urvashi@example.com", response.user().email());
        assertEquals("refresh-token", response.refreshToken());
    }

    @Test
    void loginFailsForUnknownEmail() {
        LoginRequest request = new LoginRequest("nobody@example.com", "Test@1234");
        when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        assertThrows(InvalidCredentialsException.class, () -> authService.login(request));

        verifyNoInteractions(passwordEncoder, jwtService);
    }

    @Test
    void loginFailsForWrongPassword() {
        User user = existingUser();
        LoginRequest request = new LoginRequest("urvashi@example.com", "WrongPass1");

        when(userRepository.findByEmail("urvashi@example.com")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("WrongPass1", "hashed-password")).thenReturn(false);

        assertThrows(InvalidCredentialsException.class, () -> authService.login(request));

        verify(jwtService, never()).generateAccessToken(any());
    }

    // ---------- helper ----------

    private User existingUser() {
        User user = new User();
        user.setId(1L);
        user.setName("Urvashi");
        user.setEmail("urvashi@example.com");
        user.setPasswordHash("hashed-password");
        user.setRole(Role.CUSTOMER);
        user.setCreatedAt(LocalDateTime.now());
        return user;
    }
}