-- Members with full access also reach the items that are in no collection, which nobody could see
-- before (deleting a collection leaves its items in the organization). And a collection only gives
-- access to items of its own organization. The rest is the view of V16.

DROP VIEW user_cipher_auth;

CREATE VIEW user_cipher_auth AS
    SELECT sub.cipher_uuid, sub.user_uuid, bool_and(sub.read_only) AS read_only, bool_and(sub.hide_passwords) AS hide_passwords
    FROM (
        SELECT c.uuid AS cipher_uuid, c.user_uuid, false AS read_only, false AS hide_passwords
        FROM ciphers c
        WHERE c.user_uuid IS NOT NULL AND c.organization_uuid IS NULL
        UNION ALL
        SELECT c.uuid, uo.user_uuid, uc.read_only, uc.hide_passwords
        FROM ciphers c
        INNER JOIN collection_ciphers cc ON cc.cipher_uuid = c.uuid
        INNER JOIN collections co ON co.uuid = cc.collection_uuid AND co.organization_uuid = c.organization_uuid
        INNER JOIN collection_users uc ON uc.collection_uuid = co.uuid
        INNER JOIN user_organizations uo ON uo.user_uuid = uc.user_uuid AND uo.organization_uuid = co.organization_uuid
        WHERE c.user_uuid IS NULL AND c.organization_uuid IS NOT NULL AND uo.status = 2 AND NOT uo.revoked
        UNION ALL
        SELECT c.uuid, uo.user_uuid, gc.read_only AND NOT g.access_all, gc.hide_passwords AND NOT g.access_all
        FROM ciphers c
        INNER JOIN collection_ciphers cc ON cc.cipher_uuid = c.uuid
        INNER JOIN collections co ON co.uuid = cc.collection_uuid AND co.organization_uuid = c.organization_uuid
        INNER JOIN collection_groups gc ON gc.collection_uuid = co.uuid
        INNER JOIN groups g ON g.uuid = gc.group_uuid AND g.organization_uuid = co.organization_uuid
        INNER JOIN group_users gu ON gu.group_uuid = g.uuid
        INNER JOIN user_organizations uo ON uo.user_uuid = gu.user_uuid AND uo.organization_uuid = co.organization_uuid
        WHERE c.user_uuid IS NULL AND c.organization_uuid IS NOT NULL AND uo.status = 2 AND NOT uo.revoked
        UNION ALL
        SELECT c.uuid, uo.user_uuid, false, false
        FROM ciphers c
        INNER JOIN user_organizations uo ON uo.organization_uuid = c.organization_uuid
        WHERE c.user_uuid IS NULL AND uo.status = 2 AND NOT uo.revoked AND (uo.access_all OR uo.atype < 2)
    ) sub
    GROUP BY sub.cipher_uuid, sub.user_uuid;
