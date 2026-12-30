ALTER TABLE policies
  ADD COLUMN principal_mode text,
  ADD COLUMN allowed_device_ids uuid[] NOT NULL DEFAULT '{}';

-- Existing single-selector policies have an unambiguous equivalent. Existing
-- policies containing both identity and group selectors previously required
-- both predicates; the new explicit OR mode is broader, so enabled allow
-- policies of that shape are disabled for administrator review during upgrade.
-- An allow policy with neither selector was already rejected by the API and is
-- also disabled if one was inserted out of band.
UPDATE policies
SET enabled = false,
    version = version + 1,
    updated_at = now()
WHERE enabled
  AND effect = 'allow'
  AND (
    (cardinality(allowed_identity_ids) > 0 AND cardinality(allowed_user_groups) > 0)
    OR
    (cardinality(allowed_identity_ids) = 0 AND cardinality(allowed_user_groups) = 0)
  );

UPDATE policies
SET principal_mode = CASE
  WHEN cardinality(allowed_identity_ids) > 0 AND cardinality(allowed_user_groups) > 0
    THEN 'SELECTED_IDENTITIES_OR_GROUPS'
  WHEN cardinality(allowed_identity_ids) > 0
    THEN 'SELECTED_IDENTITIES'
  WHEN cardinality(allowed_user_groups) > 0
    THEN 'SELECTED_GROUPS'
  ELSE 'ANY_AUTHENTICATED_ON_DEVICE'
END;

ALTER TABLE policies
  ALTER COLUMN principal_mode SET NOT NULL,
  ADD CONSTRAINT policies_principal_mode_check CHECK (
    principal_mode IN (
      'ANY_AUTHENTICATED_ON_DEVICE',
      'SELECTED_IDENTITIES',
      'SELECTED_GROUPS',
      'SELECTED_IDENTITIES_OR_GROUPS'
    )
  ),
  ADD CONSTRAINT policies_principal_selectors_check CHECK (
    (
      principal_mode = 'ANY_AUTHENTICATED_ON_DEVICE'
      AND cardinality(allowed_identity_ids) = 0
      AND cardinality(allowed_user_groups) = 0
    )
    OR
    (
      principal_mode = 'SELECTED_IDENTITIES'
      AND cardinality(allowed_identity_ids) > 0
      AND cardinality(allowed_user_groups) = 0
    )
    OR
    (
      principal_mode = 'SELECTED_GROUPS'
      AND cardinality(allowed_identity_ids) = 0
      AND cardinality(allowed_user_groups) > 0
    )
    OR
    (
      principal_mode = 'SELECTED_IDENTITIES_OR_GROUPS'
      AND cardinality(allowed_identity_ids) > 0
      AND cardinality(allowed_user_groups) > 0
    )
  ),
  ADD CONSTRAINT policies_allow_device_target_check CHECK (
    effect <> 'allow'
    OR NOT enabled
    OR cardinality(allowed_device_ids) > 0
    OR cardinality(allowed_device_groups) > 0
  );
