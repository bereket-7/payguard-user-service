package com.payguard.user.repository;

import com.payguard.user.domain.SigningKey;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface SigningKeyRepository extends JpaRepository<SigningKey, String> {

    Optional<SigningKey> findFirstByStatus(SigningKey.Status status);

    /**
     * Serialises key creation and rotation across replicas.
     *
     * <p>Without the write lock, two pods starting simultaneously on an empty ring would both
     * generate an ACTIVE key and one would lose the unique-index race.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select k from SigningKey k where k.status = :status")
    Optional<SigningKey> findForUpdateByStatus(@Param("status") SigningKey.Status status);

    /** Keys that must stay in JWKS: the active signer plus any still-verifiable retiring keys. */
    @Query("select k from SigningKey k where k.status = 'ACTIVE' "
            + "or (k.status = 'RETIRING' and (k.retiredAt is null or k.retiredAt > :now))")
    List<SigningKey> findVerifiable(@Param("now") Instant now);

    @Query("select k from SigningKey k where k.status = 'RETIRING' and k.retiredAt <= :now")
    List<SigningKey> findExpiredRetiring(@Param("now") Instant now);
}
