ALTER TABLE applications
  ADD COLUMN listener_protocol text NOT NULL DEFAULT 'tcp',
  ADD COLUMN listener_port integer NOT NULL DEFAULT 443;

ALTER TABLE applications
  ADD CONSTRAINT applications_listener_protocol_check
    CHECK (listener_protocol IN ('tcp')),
  ADD CONSTRAINT applications_listener_port_check
    CHECK (listener_port BETWEEN 1 AND 65535);

COMMENT ON COLUMN applications.listener_protocol IS
  'Versioned application frontend listener protocol used to compile gateway firewall tuples.';
COMMENT ON COLUMN applications.listener_port IS
  'Versioned application frontend listener destination port used to compile gateway firewall tuples.';
