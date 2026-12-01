CREATE TABLE devices (
    id UUID PRIMARY KEY,
    device_public_id TEXT NOT NULL UNIQUE,
    identity_key_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'SUSPENDED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE device_sessions (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id),
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_device_sessions_device ON device_sessions(device_id);

CREATE TABLE pairings (
    id UUID PRIMARY KEY,
    device_a_id UUID NOT NULL REFERENCES devices(id),
    device_b_id UUID NOT NULL REFERENCES devices(id),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'ACTIVE', 'REVOKED', 'SUSPENDED')),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (device_a_id <> device_b_id),
    UNIQUE (device_a_id, device_b_id)
);

CREATE TABLE relay_messages (
    id UUID PRIMARY KEY,
    pairing_id UUID NOT NULL REFERENCES pairings(id),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    sender_device_id UUID NOT NULL REFERENCES devices(id),
    recipient_device_id UUID NOT NULL REFERENCES devices(id),
    message_id TEXT NOT NULL,
    sequence_number BIGINT NOT NULL CHECK (sequence_number >= 0),
    ciphertext BYTEA NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (pairing_id, sender_device_id, message_id),
    UNIQUE (pairing_id, sequence_number),
    CHECK (sender_device_id <> recipient_device_id)
);
CREATE INDEX idx_relay_messages_recipient_order
    ON relay_messages(recipient_device_id, pairing_id, sequence_number);

CREATE TABLE delivery_receipts (
    id UUID PRIMARY KEY,
    relay_message_id UUID NOT NULL UNIQUE REFERENCES relay_messages(id) ON DELETE CASCADE,
    recipient_device_id UUID NOT NULL REFERENCES devices(id),
    status TEXT NOT NULL CHECK (status IN ('QUEUED', 'SENT', 'APP_ACKED', 'EXPIRED', 'FAILED')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ,
    app_acked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE revocation_events (
    id UUID PRIMARY KEY,
    pairing_id UUID NOT NULL REFERENCES pairings(id),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    initiated_by_device_id UUID NOT NULL REFERENCES devices(id),
    reason_code TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
