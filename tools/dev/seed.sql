-- Offline fake data for API work without registries or Nais API. Uses its own environment,
-- so inventory syncs from the mock leave it alone. Safe to run again.
BEGIN;

DELETE FROM workloads WHERE environment = 'local-seed';
DELETE FROM images WHERE name LIKE 'seed.local/%';

INSERT INTO images (name, digest, sbom_next_attempt_at)
SELECT 'seed.local/app-' || n, 'sha256:' || lpad(n::text, 64, '0'), 'infinity'
FROM generate_series(1, 20) n;

INSERT INTO workloads (environment, team, name, image_reference, image_id)
SELECT 'local-seed', 'team-' || (n % 3), 'app-' || n, i.name || ':1', i.id
FROM generate_series(1, 20) n
JOIN images i ON i.name = 'seed.local/app-' || n;

INSERT INTO vulnerabilities (id, title, db_version)
SELECT 'CVE-0000-' || lpad(n::text, 4, '0'), 'Example vulnerability ' || n, now()
FROM generate_series(1, 10) n
ON CONFLICT (id) DO NOTHING;

INSERT INTO findings (image_id, vulnerability_id, purl, package_key, installed_version, fixed_version, status, severity)
SELECT i.id, v.id, 'pkg:npm/lib-' || (i.id % 4) || '@1.0.0', 'pkg:npm/lib-' || (i.id % 4), '1.0.0',
  CASE WHEN i.id % 2 = 0 THEN '1.0.1' ELSE '' END, 'affected',
  (ARRAY['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])[1 + (i.id + length(v.id)) % 4]
FROM images i CROSS JOIN vulnerabilities v
WHERE i.name LIKE 'seed.local/%' AND v.id LIKE 'CVE-0000-%';

-- Reads fail until the KEV catalog is loaded; enrichment replaces this with the real one.
INSERT INTO kev (cve, date_added, known_ransomware_campaign)
SELECT 'CVE-0000-0001', now(), false
WHERE NOT EXISTS (SELECT 1 FROM kev);

COMMIT;
