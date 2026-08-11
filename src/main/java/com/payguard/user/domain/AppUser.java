package com.payguard.user.domain;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.*;

@Entity
@Table(name = "app_user")
public class AppUser {

    @Id
    private UUID id = UUID.randomUUID();

    @ManyToOne(optional = false)
    private Merchant merchant;

    @Column(unique = true, nullable = false)
    private String email;

    @Column(nullable = true)
    private String passwordHash;

    @Column(name = "keycloak_user_id", unique = true)
    private String keycloakUserId;

    private int failedLoginAttempts;
    private Instant lockedUntil;

    @ElementCollection(targetClass = Role.class, fetch = FetchType.EAGER)
    @CollectionTable(name = "app_user_roles", joinColumns = @JoinColumn(name = "user_id"))
    @Enumerated(EnumType.STRING)
    @Column(name = "role")
    private Set<Role> roles = new HashSet<>();

    protected AppUser() {}

    /** Legacy constructor — passwords now live in Keycloak. */
    public AppUser(Merchant merchant, String email, String passwordHash) {
        this.merchant = merchant;
        this.email = email;
        this.passwordHash = passwordHash;
    }

    public AppUser(Merchant merchant, String email) {
        this.merchant = merchant;
        this.email = email;
    }

    public UUID getId() {
        return id;
    }

    public Merchant getMerchant() {
        return merchant;
    }

    public String getEmail() {
        return email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getKeycloakUserId() {
        return keycloakUserId;
    }

    public void setKeycloakUserId(String keycloakUserId) {
        this.keycloakUserId = keycloakUserId;
    }

    public Set<Role> getRoles() {
        return roles;
    }

    public int getFailedLoginAttempts() {
        return failedLoginAttempts;
    }

    public void setFailedLoginAttempts(int failedLoginAttempts) {
        this.failedLoginAttempts = failedLoginAttempts;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }

    public void setLockedUntil(Instant lockedUntil) {
        this.lockedUntil = lockedUntil;
    }
}
