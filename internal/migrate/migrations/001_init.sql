CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    login TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    kdf_salt BYTEA NOT NULL,
    wrapped_key BYTEA NOT NULL,
    wrap_nonce BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family_id);

CREATE SEQUENCE IF NOT EXISTS secret_revision_seq;

CREATE TABLE IF NOT EXISTS secrets (
    id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    client_updated_at TIMESTAMPTZ NOT NULL,
    client_id TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT false,
    revision BIGINT NOT NULL DEFAULT nextval('secret_revision_seq'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (id, user_id)
);

CREATE INDEX IF NOT EXISTS secrets_user_revision_idx ON secrets (user_id, revision);
