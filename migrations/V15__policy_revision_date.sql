-- Newer clients refuse to evaluate the policies of a user at all if one has no revision date.
ALTER TABLE organization_policies ADD COLUMN revision_date TIMESTAMPTZ NOT NULL DEFAULT now();
