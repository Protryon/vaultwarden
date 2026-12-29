-- A device identifier names an app install, not a login: with account switching, one install
-- is signed in to several accounts at once. Keyed on the identifier alone, signing in to a
-- second account took over the first account's row and logged that account out.
ALTER TABLE devices DROP CONSTRAINT devices_pkey, ADD CONSTRAINT devices_pkey PRIMARY KEY (uuid, user_uuid);
