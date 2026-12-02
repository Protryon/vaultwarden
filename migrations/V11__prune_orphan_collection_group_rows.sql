-- One-time cleanup accompanying V10: drop collection/group assignments that can no longer
-- be valid. Removing a member did not delete their collection_users/group_users rows, so a
-- re-invited user would silently regain their old access once confirmed, and the group
-- endpoints did not check that collections/groups belonged to the same org.
--
-- Kept separate from V10 so no DML runs in the same transaction as V10's view DDL
-- (CockroachDB).

-- Per-user collection grants for users who are not (in any state) members of that org.
DELETE FROM collection_users cu
WHERE NOT EXISTS (
    SELECT 1 FROM collections co
    INNER JOIN user_organizations uo ON uo.organization_uuid = co.organization_uuid AND uo.user_uuid = cu.user_uuid
    WHERE co.uuid = cu.collection_uuid
);

-- Group memberships for users who are not members of the group's org.
DELETE FROM group_users gu
WHERE NOT EXISTS (
    SELECT 1 FROM groups g
    INNER JOIN user_organizations uo ON uo.organization_uuid = g.organization_uuid AND uo.user_uuid = gu.user_uuid
    WHERE g.uuid = gu.group_uuid
);

-- Group <-> collection links that cross organizations.
DELETE FROM collection_groups cg
WHERE NOT EXISTS (
    SELECT 1 FROM collections co
    INNER JOIN groups g ON g.organization_uuid = co.organization_uuid
    WHERE co.uuid = cg.collection_uuid AND g.uuid = cg.group_uuid
);
