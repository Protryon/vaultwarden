-- A changed address was stored as it was typed, but a login looks for it in lower case.
-- Addresses that differ only in capitals stay as they are, since they have to be unique.
UPDATE users SET email = lower(email)
WHERE email <> lower(email)
  AND NOT EXISTS (SELECT 1 FROM users other WHERE other.uuid <> users.uuid AND lower(other.email) = lower(users.email));
