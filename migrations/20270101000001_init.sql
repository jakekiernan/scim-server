CREATE TABLE api_tokens (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    external_id TEXT,
    user_name TEXT NOT NULL,
    user_name_normalized TEXT NOT NULL,
    display_name TEXT,
    nick_name TEXT,
    profile_url TEXT,
    title TEXT,
    user_type TEXT,
    preferred_language TEXT,
    locale TEXT,
    timezone TEXT,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    name JSONB NOT NULL DEFAULT '{}'::jsonb,
    emails JSONB NOT NULL DEFAULT '[]'::jsonb,
    phone_numbers JSONB NOT NULL DEFAULT '[]'::jsonb,
    ims JSONB NOT NULL DEFAULT '[]'::jsonb,
    photos JSONB NOT NULL DEFAULT '[]'::jsonb,
    addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    entitlements JSONB NOT NULL DEFAULT '[]'::jsonb,
    roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    x509_certificates JSONB NOT NULL DEFAULT '[]'::jsonb,
    enterprise JSONB,
    extra JSONB NOT NULL DEFAULT '{}'::jsonb,
    password_hash TEXT,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX users_user_name_normalized_uidx ON users (user_name_normalized);
CREATE UNIQUE INDEX users_external_id_uidx ON users (external_id) WHERE external_id IS NOT NULL;
CREATE INDEX users_display_name_idx ON users (display_name);
CREATE INDEX users_active_idx ON users (active);

CREATE TABLE groups (
    id UUID PRIMARY KEY,
    external_id TEXT,
    display_name TEXT NOT NULL,
    display_name_normalized TEXT NOT NULL,
    extra JSONB NOT NULL DEFAULT '{}'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX groups_display_name_normalized_uidx ON groups (display_name_normalized);
CREATE UNIQUE INDEX groups_external_id_uidx ON groups (external_id) WHERE external_id IS NOT NULL;

CREATE TABLE group_members (
    group_id UUID NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    member_id UUID NOT NULL,
    member_type TEXT NOT NULL CHECK (member_type IN ('User', 'Group')),
    display TEXT,
    PRIMARY KEY (group_id, member_id)
);

CREATE INDEX group_members_member_id_idx ON group_members (member_id);
