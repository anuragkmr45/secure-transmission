-- Link every newly registered personalized package to the exact device release
-- that produced it. Existing rows remain nullable so deployment of this
-- migration is non-destructive; application delivery rejects those legacy rows.

ALTER TABLE demo_device_installation_releases
  ADD CONSTRAINT demo_device_installation_releases_id_device_unique
  UNIQUE (id, device_id);

ALTER TABLE demo_client_packages
  ADD COLUMN release_id uuid,
  ADD COLUMN binding_sha256 text CHECK (
    binding_sha256 IS NULL OR binding_sha256 ~ '^[a-f0-9]{64}$'
  ),
  ADD COLUMN uninstall_credential_version integer CHECK (
    uninstall_credential_version IS NULL OR uninstall_credential_version > 0
  );

ALTER TABLE demo_client_packages
  ADD CONSTRAINT demo_client_packages_release_link_shape_check CHECK (
    (release_id IS NULL AND binding_sha256 IS NULL AND uninstall_credential_version IS NULL)
    OR
    (release_id IS NOT NULL AND binding_sha256 IS NOT NULL AND uninstall_credential_version IS NOT NULL)
  );

ALTER TABLE demo_client_packages
  ADD CONSTRAINT demo_client_packages_release_device_fk
  FOREIGN KEY (release_id, device_id)
  REFERENCES demo_device_installation_releases(id, device_id)
  ON DELETE CASCADE;

CREATE INDEX demo_client_packages_release_idx
  ON demo_client_packages(release_id)
  WHERE release_id IS NOT NULL;

COMMENT ON COLUMN demo_client_packages.release_id IS
  'Exact device installation release verified at registration; NULL legacy rows are not downloadable.';
