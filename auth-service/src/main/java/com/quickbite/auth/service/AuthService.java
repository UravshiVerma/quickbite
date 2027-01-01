package com.quickbite.auth.service;

import com.quickbite.auth.dto.*;
import com.quickbite.auth.entity.Role;
import com.quickbite.auth.entity.User;
import com.quickbite.auth.exception.EmailAlreadyExistsException;
import com.quickbite.auth.exception.InvalidCredentialsException;
import com.quickbite.auth.exception.InvalidRegistrationException;
import com.quickbite.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    @Transactional
    public UserResponse register(RegisterRequest request) {

        if (request.role() == Role.ADMIN) {
            throw new InvalidRegistrationException("Cannot register as ADMIN");
        }

        String email = request.email().trim().toLowerCase();
        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyExistsException(email);
        }

        User user = new User();
        user.setName(request.name().trim());
        user.setEmail(email);
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRole(request.role());

        User saved = userRepository.save(user);
        return new UserResponse(saved.getId(), saved.getName(), saved.getEmail(),
                saved.getRole(), saved.getCreatedAt());
    }

    @Transactional                       // not readOnly any more, login now writes a refresh token
    public LoginResponse login(LoginRequest request) {
        String email = request.email().trim().toLowerCase();
        User user = userRepository.findByEmail(email)
                .orElseThrow(InvalidCredentialsException::new);
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }
        return buildLoginResponse(user, refreshTokenService.issue(user.getId()));
    }

    @Transactional(readOnly = true)
    public UserResponse getCurrentUser(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(InvalidCredentialsException::new);
        return new UserResponse(user.getId(), user.getName(), user.getEmail(),
                user.getRole(), user.getCreatedAt());
    }

    @Transactional(readOnly = true)
    public List<UserResponse> listUsers() {
        return userRepository.findAll().stream()
                .map(u -> new UserResponse(u.getId(), u.getName(), u.getEmail(),
                        u.getRole(), u.getCreatedAt()))
                .toList();
    }

    public LoginResponse refresh(RefreshRequest request) {
        RefreshTokenService.RotationResult result = refreshTokenService.rotate(request.refreshToken());
        return buildLoginResponse(result.user(), result.refreshToken());
    }

    public void logout(RefreshRequest request) {
        refreshTokenService.revoke(request.refreshToken());
    }

    private LoginResponse buildLoginResponse(User user, String refreshToken) {
        return new LoginResponse(jwtService.generateAccessToken(user), refreshToken, "Bearer",
                jwtService.getAccessTokenSeconds(),
                new UserResponse(user.getId(), user.getName(), user.getEmail(),
                        user.getRole(), user.getCreatedAt()));
    }

    //refresh has no @Transactional. If it did, it would own the outer transaction, and the exception would mark it rollback-only even though the inner method said noRollbackFor. Leaving it off lets RefreshTokenService.rotate own the transaction.
}