package com.quickbite.auth.dto;

import com.quickbite.auth.entity.Role;
import java.time.LocalDateTime;

public record UserResponse(Long id, String name, String email, Role role, LocalDateTime createdAt) {}