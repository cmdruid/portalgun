-- The schema of a registry file at version 10 as the build at commit 38c4ac5
-- (the build installed on the live machines) leaves it: the text SQLite
-- holds in sqlite_master after that build's schemaV1 and its migrations to
-- version 10, sqlite_sequence left out. Tests create a version-10 file from
-- it, so it does not depend on code that no longer exists. Do not edit.
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE red (
  name TEXT PRIMARY KEY,
  zone TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL,
  tunnel_key TEXT NOT NULL UNIQUE,
  formats TEXT NOT NULL,
  pending INTEGER NOT NULL,
  push_attempted INTEGER NOT NULL DEFAULT 0,
  push_at INTEGER NOT NULL DEFAULT 0,
  push_outcome TEXT NOT NULL DEFAULT '',
  push_detail TEXT NOT NULL DEFAULT '',
  push_stmt_serial INTEGER NOT NULL DEFAULT 0,
  push_stmt_hash TEXT NOT NULL DEFAULT '',
  push_stmt_signed INTEGER NOT NULL DEFAULT 0
, added INTEGER NOT NULL DEFAULT 0, name_servers TEXT NOT NULL DEFAULT '[]', ds TEXT NOT NULL DEFAULT '[]') WITHOUT ROWID;
CREATE TABLE blue (
  name TEXT PRIMARY KEY,
  red TEXT NOT NULL REFERENCES red(name),
  portal_key TEXT NOT NULL UNIQUE,
  certificate_key TEXT NOT NULL,
  authority TEXT NOT NULL,
  account TEXT NOT NULL,
  formats TEXT NOT NULL
, added INTEGER NOT NULL DEFAULT 0, wildcard_authority TEXT NOT NULL DEFAULT '', wildcard_account TEXT NOT NULL DEFAULT '') WITHOUT ROWID;
CREATE TABLE name (
  name TEXT PRIMARY KEY,
  blue TEXT NOT NULL REFERENCES blue(name),
  kind TEXT NOT NULL,
  mode TEXT NOT NULL,
  account_name TEXT,
  account_uid INTEGER,
  state TEXT NOT NULL,
  generation INTEGER NOT NULL,
  added INTEGER NOT NULL
, dest_kind TEXT NOT NULL DEFAULT 'port', dest_value TEXT NOT NULL DEFAULT '', block_first INTEGER NOT NULL DEFAULT 0, block_last INTEGER NOT NULL DEFAULT 0, route_path TEXT NOT NULL DEFAULT '', route_methods TEXT NOT NULL DEFAULT '', route_max_body INTEGER NOT NULL DEFAULT 0, key_max_ttl INTEGER NOT NULL DEFAULT 0, door INTEGER NOT NULL DEFAULT 0, key_generation INTEGER NOT NULL DEFAULT 0, request_id TEXT NOT NULL DEFAULT '') WITHOUT ROWID;
CREATE TABLE history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  blue TEXT NOT NULL,
  portal_key TEXT NOT NULL,
  certificate_key TEXT NOT NULL,
  account TEXT NOT NULL,
  from_time INTEGER NOT NULL,
  to_time INTEGER
);
CREATE INDEX history_name ON history(name);
CREATE TABLE held_back (
  name TEXT PRIMARY KEY,
  portal_key TEXT NOT NULL,
  released INTEGER NOT NULL DEFAULT 0,
  released_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE blue_grant (
  blue TEXT PRIMARY KEY REFERENCES blue(name),
  serial INTEGER NOT NULL,
  hash TEXT NOT NULL,
  signed INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  left_out INTEGER NOT NULL,
  reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE action (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  text TEXT NOT NULL
);
CREATE TABLE issued_grant (
  blue TEXT NOT NULL REFERENCES blue(name),
  hash TEXT NOT NULL,
  serial INTEGER NOT NULL,
  signed INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  PRIMARY KEY (blue, hash)
) WITHOUT ROWID;
CREATE TABLE issued_statement (
  red TEXT NOT NULL REFERENCES red(name),
  hash TEXT NOT NULL,
  serial INTEGER NOT NULL,
  signed INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  PRIMARY KEY (red, hash)
) WITHOUT ROWID;
CREATE TABLE report (
  blue TEXT PRIMARY KEY REFERENCES blue(name),
  envelope BLOB NOT NULL,
  report_time INTEGER NOT NULL,
  seen INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE check_memory (
  blue TEXT PRIMARY KEY REFERENCES blue(name),
  grants_refused INTEGER NOT NULL,
  displacements INTEGER NOT NULL,
  alarms INTEGER NOT NULL,
  red_displaced INTEGER NOT NULL,
  state_created INTEGER NOT NULL,
  at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE name_generation (
  name TEXT PRIMARY KEY,
  highest INTEGER NOT NULL
, highest_key INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE TABLE dismissed_request (
  blue TEXT NOT NULL REFERENCES blue(name),
  id TEXT NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (blue, id)
) WITHOUT ROWID;
CREATE TABLE seen_request (
  blue TEXT NOT NULL REFERENCES blue(name),
  id TEXT NOT NULL,
  hash TEXT NOT NULL,
  listed INTEGER NOT NULL,
  at INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (blue, id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX name_request ON name(blue, request_id) WHERE request_id <> '';
