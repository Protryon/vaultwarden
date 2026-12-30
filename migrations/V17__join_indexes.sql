-- For joins, and for deletes that cascade, from the side that isn't first in the primary key
CREATE INDEX collection_org ON collections(organization_uuid);
CREATE INDEX collection_users_collection ON collection_users(collection_uuid);
CREATE INDEX collection_ciphers_cipher ON collection_ciphers(cipher_uuid);
CREATE INDEX collection_groups_group ON collection_groups(group_uuid);
CREATE INDEX group_org ON groups(organization_uuid);
CREATE INDEX group_users_user ON group_users(user_uuid);
CREATE INDEX user_organizations_org ON user_organizations(organization_uuid);
CREATE INDEX attachment_cipher ON attachments(cipher_uuid);
CREATE INDEX folder_ciphers_cipher ON folder_ciphers(cipher_uuid);
CREATE INDEX favorite_cipher ON favorites(cipher_uuid);
CREATE INDEX archive_cipher ON archives(cipher_uuid);
CREATE INDEX send_user ON sends(user_uuid);
CREATE INDEX event_org ON events(organization_uuid, event_date);
CREATE INDEX event_cipher ON events(cipher_uuid);
