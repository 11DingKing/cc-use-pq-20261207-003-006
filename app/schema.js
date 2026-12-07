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
  activation TEXT REFERENCES activations(id)
);
CREATE INDEX invitations_serial ON invitations(serial,expires);
CREATE TABLE activations (
  id TEXT PRIMARY KEY,
  serial TEXT NOT NULL UNIQUE REFERENCES devices(serial),
  owner TEXT NOT NULL REFERENCES people(id),
  invitation TEXT NOT NULL UNIQUE REFERENCES invitations(id),
  challenge TEXT NOT NULL UNIQUE REFERENCES challenges(id),
  customer_proof TEXT NOT NULL,
  device_proof TEXT NOT NULL,
  certificate TEXT NOT NULL,
  activated_at INTEGER NOT NULL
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
PRAGMA user_version=1;
`;
