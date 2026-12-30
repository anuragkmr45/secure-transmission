-- PowerDNS HA primary schema and corp.internal. seed data.
-- TSIG rows are inserted at smoke-test runtime so raw transfer secrets are not committed.

CREATE TABLE domains (
  id serial PRIMARY KEY,
  name varchar(255) NOT NULL,
  master varchar(128) DEFAULT NULL,
  last_check int DEFAULT NULL,
  type varchar(8) NOT NULL,
  notified_serial int DEFAULT NULL,
  account varchar(40) DEFAULT NULL,
  options text DEFAULT NULL,
  catalog varchar(255) DEFAULT NULL
);

CREATE UNIQUE INDEX name_index ON domains(name);
CREATE INDEX catalog_idx ON domains(catalog);

CREATE TABLE records (
  id bigserial PRIMARY KEY,
  domain_id int DEFAULT NULL REFERENCES domains(id) ON DELETE CASCADE,
  name varchar(255) DEFAULT NULL,
  type varchar(10) DEFAULT NULL,
  content varchar(65535) DEFAULT NULL,
  ttl int DEFAULT NULL,
  prio int DEFAULT NULL,
  disabled boolean DEFAULT false,
  ordername varchar(255),
  auth boolean DEFAULT true
);

CREATE INDEX rec_name_index ON records(name);
CREATE INDEX nametype_index ON records(name, type);
CREATE INDEX domain_id ON records(domain_id);
CREATE INDEX recordorder ON records(domain_id, ordername);

CREATE TABLE supermasters (
  ip inet NOT NULL,
  nameserver varchar(255) NOT NULL,
  account varchar(40) NOT NULL,
  PRIMARY KEY (ip, nameserver)
);

CREATE TABLE comments (
  id serial PRIMARY KEY,
  domain_id int NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  name varchar(255) NOT NULL,
  type varchar(10) NOT NULL,
  modified_at int NOT NULL,
  account varchar(40) DEFAULT NULL,
  comment varchar(65535) NOT NULL
);

CREATE INDEX comments_domain_id_idx ON comments(domain_id);
CREATE INDEX comments_name_type_idx ON comments(name, type);

CREATE TABLE domainmetadata (
  id serial PRIMARY KEY,
  domain_id int REFERENCES domains(id) ON DELETE CASCADE,
  kind varchar(32),
  content text
);

CREATE INDEX domainmetadata_idx ON domainmetadata(domain_id, kind);

CREATE TABLE cryptokeys (
  id serial PRIMARY KEY,
  domain_id int REFERENCES domains(id) ON DELETE CASCADE,
  flags int NOT NULL,
  active boolean,
  published boolean DEFAULT true,
  content text
);

CREATE INDEX domainidindex ON cryptokeys(domain_id);

CREATE TABLE tsigkeys (
  id serial PRIMARY KEY,
  name varchar(255),
  algorithm varchar(50),
  secret varchar(255)
);

CREATE UNIQUE INDEX namealgoindex ON tsigkeys(name, algorithm);

INSERT INTO domains (name, type) VALUES ('corp.internal', 'MASTER');

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'corp.internal', 'SOA', 'ns1.corp.internal hostmaster.corp.internal 2026060701 7200 3600 1209600 3600', 3600, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'corp.internal', 'NS', 'ns1.corp.internal', 3600, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'corp.internal', 'NS', 'ns2.corp.internal', 3600, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'ns1.corp.internal', 'A', '10.20.4.11', 300, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'ns2.corp.internal', 'A', '10.20.4.12', 300, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'repo.corp.internal', 'A', '10.20.4.11', 300, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'git.corp.internal', 'A', '10.20.4.12', 300, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'registry.corp.internal', 'A', '10.20.4.20', 300, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'ntp.corp.internal', 'A', '10.20.4.30', 900, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'ca.corp.internal', 'A', '10.20.4.40', 900, NULL FROM domains WHERE name = 'corp.internal';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, 'ldap.corp.internal', 'A', '10.20.4.50', 300, NULL FROM domains WHERE name = 'corp.internal';
