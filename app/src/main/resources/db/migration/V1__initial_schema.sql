-- NEXLINK Relay schema, Phase 2B-A: pairing enrollment, keys, sessions.
-- Replaces the earlier never-applied draft V1. Message/receipt tables are Phase 4.
--
-- Note: PostgreSQL regex repetition is capped at 255, so length limits are separate CHECKs.
-- Design rules (docs: RELAY_PHASE2B_DESIGN_FINAL + FINAL_CORRECTIONS):
--  * deviceId is a client-declared LABEL, never an authority. `devices` is only a reference
--    table; it carries no status and no key.
--  * The pairing key is the proof of membership. Fingerprints are unique over all history.
--  * What CHECK cannot express is enforced by triggers (transition rules, immutability,
--    deferred cross-table invariants).

CREATE TABLE devices (
    device_id  TEXT PRIMARY KEY CHECK (device_id ~ '^[A-Za-z0-9._:-]+$' AND length(device_id) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE pairings (
    pairing_id      TEXT PRIMARY KEY CHECK (pairing_id ~ '^[A-Za-z0-9._:-]+$' AND length(pairing_id) BETWEEN 22 AND 256),
    status          TEXT NOT NULL CHECK (status IN
                    ('PENDING', 'AWAITING_CONFIRMATION', 'ACTIVE', 'REVOKED', 'SUSPENDED', 'EXPIRED')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Deadline while waiting (PENDING / AWAITING_CONFIRMATION); NULL in every other state.
    expires_at      TIMESTAMPTZ,
    activated_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    revoked_by_role TEXT CHECK (revoked_by_role IN ('ADMIN', 'LINKED')),
    revoke_reason   TEXT,
    CHECK ((status IN ('PENDING', 'AWAITING_CONFIRMATION')) = (expires_at IS NOT NULL)),
    CHECK (expires_at IS NULL OR expires_at <= created_at + INTERVAL '40 minutes'),
    CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
    CHECK (status <> 'ACTIVE' OR activated_at IS NOT NULL)
);

CREATE TABLE pairing_members (
    pairing_id TEXT NOT NULL REFERENCES pairings (pairing_id),
    role       TEXT NOT NULL CHECK (role IN ('ADMIN', 'LINKED')),
    device_id  TEXT NOT NULL REFERENCES devices (device_id),
    PRIMARY KEY (pairing_id, role),
    UNIQUE (pairing_id, device_id),
    UNIQUE (pairing_id, role, device_id)
);

CREATE TABLE pairing_keys (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pairing_id         TEXT   NOT NULL,
    role               TEXT   NOT NULL,
    device_id          TEXT   NOT NULL,
    algorithm          TEXT   NOT NULL CHECK (algorithm = 'ED25519'),
    key_format_version INT    NOT NULL CHECK (key_format_version >= 0),
    tink_key_id        BIGINT NOT NULL,
    key_generation     INT    NOT NULL CHECK (key_generation >= 1),
    output_prefix      TEXT   NOT NULL CHECK (output_prefix = 'TINK'),
    keyset_public      BYTEA  NOT NULL CHECK (octet_length(keyset_public) BETWEEN 1 AND 256),
    raw_public_key     BYTEA  NOT NULL CHECK (octet_length(raw_public_key) = 32),
    fingerprint        BYTEA  NOT NULL CHECK (octet_length(fingerprint) = 32),
    status             TEXT   NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'SUPERSEDED')),
    registered_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at         TIMESTAMPTZ,
    CHECK ((status = 'ACTIVE') = (revoked_at IS NULL)),
    -- The fingerprint must be exactly SHA-256( lp("NEXLINK-KEY-FP") || int32(1) || lp("ED25519") || lp(raw) ),
    -- lp = 32-bit big-endian length + bytes. The database refuses a fingerprint that does not
    -- describe the stored raw key.
    CHECK (fingerprint = sha256(
        int4send(14) || convert_to('NEXLINK-KEY-FP', 'UTF8') ||
        int4send(1) ||
        int4send(7) || convert_to('ED25519', 'UTF8') ||
        int4send(32) || raw_public_key)),
    FOREIGN KEY (pairing_id, role, device_id)
        REFERENCES pairing_members (pairing_id, role, device_id),
    UNIQUE (id, pairing_id, device_id),
    UNIQUE (pairing_id, role, key_generation),
    -- Unique over the whole history (ACTIVE, REVOKED and SUPERSEDED alike): a revoked key can
    -- never be registered again, in this or any other pairing.
    UNIQUE (fingerprint),
    UNIQUE (raw_public_key)
);
CREATE UNIQUE INDEX uq_pairing_keys_active_role ON pairing_keys (pairing_id, role) WHERE status = 'ACTIVE';

CREATE TABLE enrollment_codes (
    id                    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pairing_id            TEXT  NOT NULL REFERENCES pairings (pairing_id),
    code_hash             BYTEA NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    consumed_by_device_id TEXT REFERENCES devices (device_id),
    superseded_at         TIMESTAMPTZ,
    invalidated_at        TIMESTAMPTZ,
    -- Counts failed proofs made WITH the correct code only. A wrong code never touches this row.
    failed_attempts       INT NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    max_attempts          INT NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
    CHECK (expires_at > created_at),
    CHECK (expires_at <= created_at + INTERVAL '10 minutes'),
    CHECK (failed_attempts <= max_attempts),
    CHECK (num_nonnulls(consumed_at, superseded_at, invalidated_at) <= 1),
    CHECK ((consumed_at IS NULL) = (consumed_by_device_id IS NULL))
);
CREATE UNIQUE INDEX uq_enrollment_code_live ON enrollment_codes (pairing_id)
    WHERE consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL;

CREATE TABLE auth_challenges (
    id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    nonce_hash  BYTEA NOT NULL UNIQUE CHECK (octet_length(nonce_hash) = 32),
    purpose     TEXT NOT NULL CHECK (purpose IN
                ('PAIRING_CREATE', 'PAIRING_ACTIVATE', 'PAIRING_CONFIRM', 'CODE_REISSUE',
                 'PAIRING_REVOKE', 'PAIRING_STATUS', 'SESSION')),
    pairing_id  TEXT REFERENCES pairings (pairing_id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (expires_at > created_at),
    CHECK (expires_at <= created_at + INTERVAL '120 seconds'),
    -- PAIRING_CREATE (pairing not yet created) and SESSION (many pairings) carry no pairing_id.
    CHECK ((purpose IN ('PAIRING_CREATE', 'SESSION')) = (pairing_id IS NULL))
);

CREATE TABLE device_sessions (
    id            TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    device_id     TEXT  NOT NULL REFERENCES devices (device_id),
    token_hash    BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    issued_at     TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    revoke_reason TEXT,
    CHECK (expires_at > issued_at),
    CHECK (expires_at <= issued_at + INTERVAL '1 hour'),
    CHECK (revoked_at IS NULL OR revoked_at >= issued_at),
    UNIQUE (id, device_id)
);

CREATE TABLE session_pairings (
    session_id TEXT   NOT NULL,
    device_id  TEXT   NOT NULL,
    pairing_id TEXT   NOT NULL,
    key_id     BIGINT NOT NULL,
    PRIMARY KEY (session_id, pairing_id),
    FOREIGN KEY (session_id, device_id)
        REFERENCES device_sessions (id, device_id) ON DELETE CASCADE,
    -- The key must belong to this very pairing and to the session's device.
    FOREIGN KEY (key_id, pairing_id, device_id)
        REFERENCES pairing_keys (id, pairing_id, device_id)
);

-- Audit log: fixed columns only, so secrets have nowhere to go.
CREATE TABLE audit_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    event       TEXT NOT NULL CHECK (event IN
                ('PAIRING_CREATED', 'PAIRING_ACTIVATED', 'PAIRING_CONFIRMED', 'PAIRING_REVOKED',
                 'PAIRING_EXPIRED', 'CODE_ISSUED', 'CODE_CONSUMED', 'ENROLLMENT_REJECTED',
                 'SESSION_ISSUED', 'SESSION_REVOKED', 'RATE_LIMITED')),
    pairing_id  TEXT,
    device_id   TEXT,
    role        TEXT CHECK (role IN ('ADMIN', 'LINKED')),
    result_code TEXT CHECK (result_code ~ '^[A-Z_]{1,40}$'),
    key_fingerprint BYTEA CHECK (octet_length(key_fingerprint) = 32),
    source_hash BYTEA CHECK (octet_length(source_hash) = 32)
);

-- ---------------------------------------------------------------------------------------------
-- Triggers
-- ---------------------------------------------------------------------------------------------

-- History is never deleted: a deleted key row would free its fingerprint for re-registration.
CREATE FUNCTION relay_forbid_delete() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'rows of % are never deleted', TG_TABLE_NAME USING ERRCODE = '23000';
END;
$fn$;
CREATE TRIGGER trg_pairings_no_delete BEFORE DELETE ON pairings
    FOR EACH ROW EXECUTE FUNCTION relay_forbid_delete();
CREATE TRIGGER trg_pairing_members_no_delete BEFORE DELETE ON pairing_members
    FOR EACH ROW EXECUTE FUNCTION relay_forbid_delete();
CREATE TRIGGER trg_pairing_keys_no_delete BEFORE DELETE ON pairing_keys
    FOR EACH ROW EXECUTE FUNCTION relay_forbid_delete();

-- Pairing lifecycle: REVOKED and EXPIRED are terminal; only the listed moves are legal.
CREATE FUNCTION relay_pairing_transition() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    IF NEW.pairing_id <> OLD.pairing_id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'pairing identity is immutable' USING ERRCODE = '23000';
    END IF;
    IF NEW.status = OLD.status THEN
        RETURN NEW;
    END IF;
    IF NOT (
        (OLD.status = 'PENDING'               AND NEW.status IN ('AWAITING_CONFIRMATION', 'EXPIRED', 'REVOKED')) OR
        (OLD.status = 'AWAITING_CONFIRMATION' AND NEW.status IN ('ACTIVE', 'EXPIRED', 'REVOKED')) OR
        (OLD.status = 'ACTIVE'                AND NEW.status IN ('SUSPENDED', 'REVOKED')) OR
        (OLD.status = 'SUSPENDED'             AND NEW.status IN ('ACTIVE', 'REVOKED'))
    ) THEN
        RAISE EXCEPTION 'illegal pairing transition % -> %', OLD.status, NEW.status USING ERRCODE = '23000';
    END IF;
    RETURN NEW;
END;
$fn$;
CREATE TRIGGER trg_pairings_transition BEFORE UPDATE ON pairings
    FOR EACH ROW EXECUTE FUNCTION relay_pairing_transition();

-- Key rows: material is immutable; ACTIVE may become REVOKED or SUPERSEDED, never the reverse.
CREATE FUNCTION relay_key_update() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    IF NEW.pairing_id <> OLD.pairing_id OR NEW.role <> OLD.role OR NEW.device_id <> OLD.device_id
       OR NEW.algorithm <> OLD.algorithm OR NEW.key_format_version <> OLD.key_format_version
       OR NEW.tink_key_id <> OLD.tink_key_id OR NEW.key_generation <> OLD.key_generation
       OR NEW.output_prefix <> OLD.output_prefix OR NEW.keyset_public <> OLD.keyset_public
       OR NEW.raw_public_key <> OLD.raw_public_key OR NEW.fingerprint <> OLD.fingerprint
       OR NEW.registered_at <> OLD.registered_at THEN
        RAISE EXCEPTION 'key material is immutable' USING ERRCODE = '23000';
    END IF;
    IF OLD.status <> 'ACTIVE' AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'a % key can never change state again', OLD.status USING ERRCODE = '23000';
    END IF;
    RETURN NEW;
END;
$fn$;
CREATE TRIGGER trg_pairing_keys_update BEFORE UPDATE ON pairing_keys
    FOR EACH ROW EXECUTE FUNCTION relay_key_update();

-- Cross-table invariants, checked at COMMIT for every pairing a statement touched.
CREATE FUNCTION relay_check_pairing(p_id TEXT) RETURNS void LANGUAGE plpgsql AS $fn$
DECLARE
    p_status TEXT;
    has_admin_member BOOLEAN;
    has_linked_member BOOLEAN;
    has_admin_key BOOLEAN;
    has_linked_key BOOLEAN;
BEGIN
    SELECT status INTO p_status FROM pairings WHERE pairing_id = p_id;
    IF p_status IS NULL THEN
        RETURN;
    END IF;

    SELECT EXISTS (SELECT 1 FROM pairing_members WHERE pairing_id = p_id AND role = 'ADMIN'),
           EXISTS (SELECT 1 FROM pairing_members WHERE pairing_id = p_id AND role = 'LINKED'),
           EXISTS (SELECT 1 FROM pairing_keys WHERE pairing_id = p_id AND role = 'ADMIN'  AND status = 'ACTIVE'),
           EXISTS (SELECT 1 FROM pairing_keys WHERE pairing_id = p_id AND role = 'LINKED' AND status = 'ACTIVE')
      INTO has_admin_member, has_linked_member, has_admin_key, has_linked_key;

    IF p_status = 'PENDING' THEN
        IF NOT (has_admin_member AND has_admin_key) THEN
            RAISE EXCEPTION 'PENDING pairing % needs its admin member and active admin key', p_id USING ERRCODE = '23000';
        END IF;
        IF has_linked_member OR has_linked_key THEN
            RAISE EXCEPTION 'PENDING pairing % must not have a linked side yet', p_id USING ERRCODE = '23000';
        END IF;
    ELSIF p_status IN ('AWAITING_CONFIRMATION', 'ACTIVE') THEN
        IF NOT (has_admin_member AND has_linked_member AND has_admin_key AND has_linked_key) THEN
            RAISE EXCEPTION '% pairing % needs both members and both active keys', p_status, p_id USING ERRCODE = '23000';
        END IF;
    ELSIF p_status IN ('REVOKED', 'EXPIRED') THEN
        IF has_admin_key OR has_linked_key THEN
            RAISE EXCEPTION '% pairing % must not keep an active key', p_status, p_id USING ERRCODE = '23000';
        END IF;
        IF EXISTS (SELECT 1 FROM enrollment_codes
                    WHERE pairing_id = p_id AND consumed_at IS NULL
                      AND superseded_at IS NULL AND invalidated_at IS NULL) THEN
            RAISE EXCEPTION '% pairing % must not keep a live enrollment code', p_status, p_id USING ERRCODE = '23000';
        END IF;
    END IF;

    -- Session grants only exist for ACTIVE pairings whose granted key is still ACTIVE.
    IF EXISTS (SELECT 1 FROM session_pairings sp
                 JOIN pairing_keys k ON k.id = sp.key_id
                WHERE sp.pairing_id = p_id AND (p_status <> 'ACTIVE' OR k.status <> 'ACTIVE')) THEN
        RAISE EXCEPTION 'pairing % has a session grant that is no longer valid', p_id USING ERRCODE = '23000';
    END IF;
END;
$fn$;

CREATE FUNCTION relay_check_pairing_trigger() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM relay_check_pairing(NEW.pairing_id);
    RETURN NULL;
END;
$fn$;

CREATE CONSTRAINT TRIGGER ctrg_pairings_invariants AFTER INSERT OR UPDATE ON pairings
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION relay_check_pairing_trigger();
CREATE CONSTRAINT TRIGGER ctrg_members_invariants AFTER INSERT OR UPDATE ON pairing_members
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION relay_check_pairing_trigger();
CREATE CONSTRAINT TRIGGER ctrg_keys_invariants AFTER INSERT OR UPDATE ON pairing_keys
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION relay_check_pairing_trigger();
CREATE CONSTRAINT TRIGGER ctrg_codes_invariants AFTER INSERT OR UPDATE ON enrollment_codes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION relay_check_pairing_trigger();
CREATE CONSTRAINT TRIGGER ctrg_grants_invariants AFTER INSERT OR UPDATE ON session_pairings
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION relay_check_pairing_trigger();
