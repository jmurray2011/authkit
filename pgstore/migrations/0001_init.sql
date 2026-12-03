-- authkit schema, version 1. Requires PostgreSQL 15 or newer.
--
-- Columns ending in _key hold ASCII-case-folded values, computed by the
-- application: PostgreSQL's lower() folds non-ASCII letters too, which
-- would make look-alike addresses collide (see package authkit).

CREATE TABLE authkit.orgs (
    id          text PRIMARY KEY,
    require_sso boolean NOT NULL DEFAULT false,
    scim        boolean NOT NULL DEFAULT false
);

-- A verified email domain belongs to at most one org.
CREATE TABLE authkit.org_domains (
    domain text PRIMARY KEY,
    org_id text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE
);
CREATE INDEX ON authkit.org_domains (org_id);

CREATE TABLE authkit.connections (
    id               text PRIMARY KEY,
    org_id           text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE,
    disabled         boolean NOT NULL DEFAULT false,
    jit_enabled      boolean NOT NULL DEFAULT false,
    jit_default_role text NOT NULL DEFAULT '',
    sync_groups      boolean NOT NULL DEFAULT false
);

CREATE TABLE authkit.users (
    id        text PRIMARY KEY,
    email     text NOT NULL,
    email_key text NOT NULL UNIQUE,
    suspended boolean NOT NULL DEFAULT false
);

CREATE TABLE authkit.identities (
    connection_id text NOT NULL REFERENCES authkit.connections (id) ON DELETE CASCADE,
    subject       text NOT NULL,
    user_id       text NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    PRIMARY KEY (connection_id, subject)
);
CREATE INDEX ON authkit.identities (user_id);

CREATE TABLE authkit.memberships (
    user_id   text NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    org_id    text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE,
    source    text NOT NULL,
    suspended boolean NOT NULL DEFAULT false,
    PRIMARY KEY (user_id, org_id)
);
CREATE INDEX ON authkit.memberships (org_id);

CREATE TABLE authkit.groups (
    id          text PRIMARY KEY,
    org_id      text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE,
    name        text NOT NULL,
    name_key    text NOT NULL,
    external_id text NOT NULL DEFAULT '',
    source      text NOT NULL,
    created     timestamptz NOT NULL,
    modified    timestamptz NOT NULL,
    UNIQUE (org_id, name_key)
);

CREATE TABLE authkit.group_members (
    group_id text NOT NULL REFERENCES authkit.groups (id) ON DELETE CASCADE,
    user_id  text NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    source   text NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX ON authkit.group_members (user_id);

-- Exactly one of user_id and group_id is set.
CREATE TABLE authkit.role_bindings (
    org_id   text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE,
    role_id  text NOT NULL,
    user_id  text REFERENCES authkit.users (id) ON DELETE CASCADE,
    group_id text REFERENCES authkit.groups (id) ON DELETE CASCADE,
    CHECK ((user_id IS NULL) <> (group_id IS NULL)),
    UNIQUE NULLS NOT DISTINCT (org_id, role_id, user_id, group_id)
);

-- SCIM attributes of a provisioned user, per org. Removing the membership
-- removes them.
CREATE TABLE authkit.scim_users (
    user_id       text NOT NULL,
    org_id        text NOT NULL,
    external_id   text NOT NULL DEFAULT '',
    user_name     text NOT NULL,
    user_name_key text NOT NULL,
    display_name  text NOT NULL DEFAULT '',
    given_name    text NOT NULL DEFAULT '',
    family_name   text NOT NULL DEFAULT '',
    created       timestamptz NOT NULL,
    modified      timestamptz NOT NULL,
    PRIMARY KEY (user_id, org_id),
    UNIQUE (org_id, user_name_key),
    FOREIGN KEY (user_id, org_id) REFERENCES authkit.memberships (user_id, org_id) ON DELETE CASCADE
);

CREATE TABLE authkit.scim_tokens (
    token_hash bytea PRIMARY KEY,
    org_id     text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE
);

CREATE TABLE authkit.sessions (
    token_hash    bytea PRIMARY KEY,
    user_id       text NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    org_id        text NOT NULL REFERENCES authkit.orgs (id) ON DELETE CASCADE,
    method        text NOT NULL,
    connection_id text NOT NULL DEFAULT '',
    created       timestamptz NOT NULL,
    expires       timestamptz NOT NULL
);
CREATE INDEX ON authkit.sessions (user_id, org_id);
CREATE INDEX ON authkit.sessions (expires);

CREATE TABLE authkit.passkey_credentials (
    id              bytea PRIMARY KEY,
    user_id         text NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    public_key      bytea NOT NULL,
    sign_count      bigint NOT NULL,
    backup_eligible boolean NOT NULL,
    backup_state    boolean NOT NULL,
    transports      text[] NOT NULL DEFAULT '{}',
    aaguid          bytea NOT NULL,
    created         timestamptz NOT NULL,
    last_used       timestamptz NOT NULL
);
CREATE INDEX ON authkit.passkey_credentials (user_id);

CREATE TABLE authkit.pending_state (
    key     text PRIMARY KEY,
    val     bytea NOT NULL,
    expires timestamptz NOT NULL
);
CREATE INDEX ON authkit.pending_state (expires);
