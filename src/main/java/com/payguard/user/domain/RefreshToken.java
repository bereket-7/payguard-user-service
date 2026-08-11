package com.payguard.user.domain;
import jakarta.persistence.*; import java.time.Instant; import java.util.UUID;
@Entity public class RefreshToken { 
    @Id private UUID id=UUID.randomUUID();
     @ManyToOne(optional=false) private AppUser user;
      @Column(nullable=false) private UUID familyId; 
      @Column(nullable=false,unique=true) private String tokenHash; 
      private Instant expiresAt; 
      private Instant revokedAt; 
      protected RefreshToken(){} public RefreshToken(AppUser u,UUID f,String h,Instant e){user=u;familyId=f;tokenHash=h;expiresAt=e;} public AppUser getUser(){return user;} public UUID getFamilyId(){return familyId;} public String getTokenHash(){return tokenHash;} public Instant getExpiresAt(){return expiresAt;} public Instant getRevokedAt(){return revokedAt;} public void revoke(){revokedAt=Instant.now();} }
