-- Groups synced from sign-in belong to the connection that named them, so
-- two IdPs in one org that send the same group name get different groups.
-- SCIM groups have no connection. Groups synced before this migration have
-- none either: sign-in no longer adds members to them and removes the
-- members it added, so roles bound to them must be rebound.
ALTER TABLE authkit.groups ADD COLUMN connection_id text NOT NULL DEFAULT '';
ALTER TABLE authkit.groups DROP CONSTRAINT groups_org_id_name_key_key;
ALTER TABLE authkit.groups ADD CONSTRAINT groups_org_id_connection_id_name_key_key
    UNIQUE (org_id, connection_id, name_key);
