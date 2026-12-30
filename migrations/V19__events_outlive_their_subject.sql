-- The log has to say what was deleted. With these keys an item could not be deleted for good while
-- events were on, and the events of a collection, group or policy went away with it.
-- The second name of each is the one that older versions of CockroachDB gave it.
ALTER TABLE events DROP CONSTRAINT IF EXISTS events_cipher_uuid_fkey;
ALTER TABLE events DROP CONSTRAINT IF EXISTS fk_cipher_uuid_ref_ciphers;
ALTER TABLE events DROP CONSTRAINT IF EXISTS events_collection_uuid_fkey;
ALTER TABLE events DROP CONSTRAINT IF EXISTS fk_collection_uuid_ref_collections;
ALTER TABLE events DROP CONSTRAINT IF EXISTS events_group_uuid_fkey;
ALTER TABLE events DROP CONSTRAINT IF EXISTS fk_group_uuid_ref_groups;
ALTER TABLE events DROP CONSTRAINT IF EXISTS events_policy_uuid_fkey;
ALTER TABLE events DROP CONSTRAINT IF EXISTS fk_policy_uuid_ref_organization_policies;
