-- Shared JWT signing key ring.
--
-- Keys were previously generated in-memory per JVM, so with more than one replica pod A signed
-- tokens pod B could not verify, every restart invalidated all outstanding access tokens, and
-- /internal/v1/keys/rotate only affected the one pod that served the request.
--
-- The private key is stored wrapped by an external KMS/secret-manager data key; the application
-- never persists cleartext key material.
create table signing_keys (
    kid                varchar(64)  primary key,
    public_jwk         text         not null,
    wrapped_private_key text        not null,
    key_wrap_id        varchar(255) not null,
    algorithm          varchar(16)  not null default 'RS256',
    status             varchar(16)  not null,
    created_at         timestamptz  not null,
    activated_at       timestamptz,
    retired_at         timestamptz,
    constraint signing_keys_status_check check (status in ('ACTIVE', 'RETIRING', 'RETIRED'))
);

-- At most one ACTIVE signing key at a time; retiring keys stay verifiable until they expire.
create unique index idx_signing_keys_single_active
    on signing_keys (status)
    where status = 'ACTIVE';

create index idx_signing_keys_verifiable
    on signing_keys (status, retired_at);
