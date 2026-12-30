CREATE INDEX IF NOT EXISTS outbox_events_status_created_idx
  ON outbox_events (status, created_at DESC);

CREATE INDEX IF NOT EXISTS applications_created_id_idx
  ON applications (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS application_activation_events_latest_idx
  ON application_activation_events (application_id, generation, created_at DESC);

CREATE INDEX IF NOT EXISTS audit_events_application_created_idx
  ON audit_events (application_id, created_at DESC);
