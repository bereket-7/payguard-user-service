package com.payguard.user.repository;

import com.payguard.user.domain.AppUser;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<AppUser, UUID> {

    Optional<AppUser> findByEmailIgnoreCase(String email);

    List<AppUser> findByMerchant_Id(UUID merchantId);

    List<AppUser> findByKeycloakUserIdIsNull();
}
