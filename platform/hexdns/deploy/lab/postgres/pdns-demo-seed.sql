-- Optional PowerDNS demo fixture for legacy smoke/demo environments.
--
-- Do not mount this file in the default UI-first QA lab. Default lab startup
-- must not create provider-only zones behind the Manager UI. Use this only
-- when a disposable demo explicitly needs preloaded corp.internal. answers
-- without exercising the Manager create/publish workflow.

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

INSERT INTO domains (name, type) VALUES ('0.10.in-addr.arpa', 'MASTER');

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, '0.10.in-addr.arpa', 'SOA', 'ns1.corp.internal hostmaster.corp.internal 2026060701 7200 3600 1209600 3600', 3600, NULL FROM domains WHERE name = '0.10.in-addr.arpa';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, '0.10.in-addr.arpa', 'NS', 'ns1.corp.internal', 3600, NULL FROM domains WHERE name = '0.10.in-addr.arpa';

INSERT INTO records (domain_id, name, type, content, ttl, prio)
SELECT id, '11.0.0.0.10.in-addr.arpa', 'PTR', 'repo.corp.internal', 300, NULL FROM domains WHERE name = '0.10.in-addr.arpa';
