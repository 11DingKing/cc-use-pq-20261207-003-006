export const schema = `
CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE people (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('admin','factory','quality','channel','owner','support','auditor')),
  public_key TEXT NOT NULL UNIQUE,
  region TEXT,
  enrolled_at INTEGER NOT NULL,
  disabled_at INTEGER,
  CHECK((role='channel')=(region IS NOT NULL))
);
CREATE TABLE devices (
  serial TEXT PRIMARY KEY,
  model TEXT NOT NULL,
  market TEXT NOT NULL,
  public_key TEXT NOT NULL UNIQUE,
  factory TEXT NOT NULL REFERENCES people(id),
  registered_at INTEGER NOT NULL,
  registration TEXT NOT NULL,
  quality_by TEXT REFERENCES people(id),
  qualified_at INTEGER,
  quality_note TEXT,
  custodian TEXT REFERENCES people(id),
  batch TEXT REFERENCES batches(id),
  owner TEXT REFERENCES people(id),
  activation TEXT REFERENCES activations(id),
  state TEXT NOT NULL CHECK(state IN
    ('pending','qualified','in_transit','received','active','frozen','retired')),
  generation INTEGER NOT NULL DEFAULT 1,
  CHECK((state IN ('active','frozen','retired'))=(owner IS NOT NULL))
);
CREATE TABLE challenges (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK(purpose IN ('command','register','activate','session')),
  subject TEXT NOT NULL,
  actor TEXT REFERENCES people(id),
  binding TEXT NOT NULL,
  issued INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  used_at INTEGER,
  proof_hash TEXT
);
CREATE INDEX challenges_subject ON challenges(purpose,subject,expires,used_at);
CREATE TABLE commands (
  actor TEXT NOT NULL REFERENCES people(id),
  request TEXT NOT NULL,
  operation TEXT NOT NULL,
  digest TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE REFERENCES challenges(id),
  response TEXT NOT NULL,
  accepted_at INTEGER NOT NULL,
  PRIMARY KEY(actor,request)
);
CREATE TABLE batches (
  id TEXT PRIMARY KEY,
  factory TEXT NOT NULL REFERENCES people(id),
  channel TEXT NOT NULL REFERENCES people(id),
  market TEXT NOT NULL,
  manifest TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  dispatch TEXT,
  dispatched_at INTEGER,
  received_at INTEGER,
  receipt TEXT
);
CREATE TABLE batch_devices (
  batch TEXT NOT NULL REFERENCES batches(id),
  serial TEXT NOT NULL UNIQUE REFERENCES devices(serial),
  PRIMARY KEY(batch,serial)
);
CREATE TABLE invitations (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  channel TEXT NOT NULL REFERENCES people(id),
  owner TEXT NOT NULL REFERENCES people(id),
  secret_digest TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  cancelled_at INTEGER,
  claimed_at INTEGER,
  activation TEXT REFERENCES activations(id),
  period INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX invitations_serial ON invitations(serial,expires);
CREATE TABLE activations (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  period INTEGER NOT NULL DEFAULT 1,
  owner TEXT NOT NULL REFERENCES people(id),
  invitation TEXT NOT NULL UNIQUE REFERENCES invitations(id),
  challenge TEXT NOT NULL UNIQUE REFERENCES challenges(id),
  customer_proof TEXT NOT NULL,
  device_proof TEXT NOT NULL,
  certificate TEXT NOT NULL,
  activated_at INTEGER NOT NULL,
  UNIQUE(serial,period)
);
CREATE TABLE service_cases (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  owner TEXT NOT NULL REFERENCES people(id),
  requested_at INTEGER NOT NULL,
  reason TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('open','cleared','retired')),
  resolved_at INTEGER,
  resolved_by TEXT REFERENCES people(id),
  disposition TEXT,
  generation INTEGER NOT NULL
);
CREATE UNIQUE INDEX live_case ON service_cases(serial) WHERE state='open';
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  owner TEXT NOT NULL REFERENCES people(id),
  challenge TEXT NOT NULL UNIQUE REFERENCES challenges(id),
  generation INTEGER NOT NULL,
  issued INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  scope TEXT NOT NULL,
  certificate TEXT NOT NULL,
  owner_proof TEXT NOT NULL,
  device_proof TEXT NOT NULL
);
CREATE INDEX sessions_device ON sessions(serial,generation);
CREATE TABLE access_reads (
  session TEXT NOT NULL REFERENCES sessions(id),
  request TEXT NOT NULL,
  requested_at INTEGER NOT NULL,
  request_digest TEXT NOT NULL,
  response TEXT NOT NULL,
  PRIMARY KEY(session,request)
);
CREATE TABLE recoveries (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  channel TEXT NOT NULL REFERENCES people(id),
  owner TEXT NOT NULL REFERENCES people(id),
  period INTEGER NOT NULL,
  reason TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','completed','cancelled')),
  opened_at INTEGER NOT NULL,
  received_at INTEGER,
  physical_qualified_at INTEGER,
  physical_note TEXT,
  physical_proof TEXT,
  released_at INTEGER,
  release_envelope TEXT,
  release_digest TEXT,
  release_ref TEXT,
  cleaned_at INTEGER,
  cleanup_note TEXT,
  cleanup_digest TEXT,
  cleanup_proof TEXT,
  completed_at INTEGER,
  certificate TEXT,
  cancelled_at INTEGER,
  cancel_reason TEXT
);
CREATE INDEX recoveries_serial_state ON recoveries(serial,state);
CREATE INDEX recoveries_release_digest ON recoveries(release_digest);
-- At most one completed closure per ownership period; cancelled attempts may
-- coexist with a later formal matter for the same period.
CREATE UNIQUE INDEX recovery_completed_period ON recoveries(serial,period) WHERE state='completed';
CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  data TEXT NOT NULL,
  previous TEXT NOT NULL,
  mac TEXT NOT NULL UNIQUE
);
PRAGMA user_version=2;
`;

// Upgrades a version-1 database (single activation per serial) to the
// two-ownership-period model used by formal device recovery.
export function migrateV1ToV2(inner) {
  inner.exec(`
BEGIN IMMEDIATE;
CREATE TABLE activations_v2 (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  period INTEGER NOT NULL DEFAULT 1,
  owner TEXT NOT NULL REFERENCES people(id),
  invitation TEXT NOT NULL UNIQUE REFERENCES invitations(id),
  challenge TEXT NOT NULL UNIQUE REFERENCES challenges(id),
  customer_proof TEXT NOT NULL,
  device_proof TEXT NOT NULL,
  certificate TEXT NOT NULL,
  activated_at INTEGER NOT NULL,
  UNIQUE(serial,period)
);
INSERT INTO activations_v2
  (id,serial,period,owner,invitation,challenge,customer_proof,device_proof,certificate,activated_at)
SELECT id,serial,1,owner,invitation,challenge,customer_proof,device_proof,certificate,activated_at
FROM activations;
DROP TABLE activations;
ALTER TABLE activations_v2 RENAME TO activations;
ALTER TABLE invitations ADD COLUMN period INTEGER NOT NULL DEFAULT 1;
CREATE TABLE recoveries (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL REFERENCES devices(serial),
  channel TEXT NOT NULL REFERENCES people(id),
  owner TEXT NOT NULL REFERENCES people(id),
  period INTEGER NOT NULL,
  reason TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','completed','cancelled')),
  opened_at INTEGER NOT NULL,
  received_at INTEGER,
  physical_qualified_at INTEGER,
  physical_note TEXT,
  physical_proof TEXT,
  released_at INTEGER,
  release_envelope TEXT,
  release_digest TEXT,
  release_ref TEXT,
  cleaned_at INTEGER,
  cleanup_note TEXT,
  cleanup_digest TEXT,
  cleanup_proof TEXT,
  completed_at INTEGER,
  certificate TEXT,
  cancelled_at INTEGER,
  cancel_reason TEXT
);
CREATE INDEX recoveries_serial_state ON recoveries(serial,state);
CREATE INDEX recoveries_release_digest ON recoveries(release_digest);
CREATE UNIQUE INDEX recovery_completed_period ON recoveries(serial,period) WHERE state='completed';
PRAGMA user_version=2;
COMMIT;
`);
}
