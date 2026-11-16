// Package registry is the admin's registry: one SQLite file that holds
// everything the admin host knows about the red gateways, the blue machines,
// their names, who held each name, what the admin has signed and what it last
// pushed (SPEC §4 "Administration on the admin host", §7, §9).
//
// # Using it
//
// Open a state directory with state.Open, then call Open on it. Every method
// that changes anything runs in one transaction that takes the file's write
// lock first, so two runs of the program cannot interleave: the second waits a
// few seconds and then fails with ErrStorage. A method either does all it
// says or nothing.
//
// # Rules every method follows
//
//   - No clock. A method that records a time takes it as Unix seconds from the
//     caller, which must be above zero. Nothing here reads the time.
//   - No error contains any part of what the caller passed in or what the file
//     holds. Every error is one of the sentinel errors below, possibly
//     wrapped with a fixed text that names the rule broken (use errors.Is).
//     Failures of the database itself are always ErrStorage, never the
//     driver's text.
//   - A name, a key or a text is checked by the rules of its own package
//     (names, signed, pairing, grant) before it is stored. A value that comes
//     back from a getter is in its canonical form.
//
// # Push state
//
// Each red has a pending flag. Every method that changes what the file
// pushed to that red would contain sets it, in the same transaction: adding,
// removing or re-pairing one of its blue machines, activating a name or
// removing an active name of one of them, and replacing the red's tunnel key.
// A newly added red is pending too. Only RecordPush with the outcome
// OutcomeAccepted clears it.
package registry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
	_ "modernc.org/sqlite" // the driver, registered as "sqlite"
)

// FileName is the registry's file inside its state directory.
const FileName = "registry.db"

// SchemaVersion is the one schema version this program reads and writes.
const SchemaVersion = 11

// The errors. Test with errors.Is. None holds any part of an input or of what
// the file holds.
var (
	// ErrNotFound: the red, blue or name asked for is not
	// registered.
	ErrNotFound = errors.New("registry: not found")
	// ErrExists: the thing is already registered, or would collide with one
	// that is. Wrapped with a fixed text that says which rule.
	ErrExists = errors.New("registry: already exists")
	// ErrInUse: a red that still has blue machines cannot be removed.
	ErrInUse = errors.New("registry: still in use")
	// ErrInvalid: an argument breaks a rule. Always wrapped with a fixed text
	// that names the rule.
	ErrInvalid = errors.New("registry: invalid")
	// ErrHeldBack: the name was held by another machine and has not been
	// released (SPEC §5 "Held back"); see AddName and Release.
	ErrHeldBack = errors.New("registry: name is held back")
	// ErrClockBehind: the caller's time is earlier than the newest signing
	// time on record. It is grant.ErrClockBehind itself.
	ErrClockBehind = grant.ErrClockBehind
	// ErrSignerChanged: the registry records which kind of key signs and
	// which key; a different one is refused (SPEC §12).
	ErrSignerChanged = errors.New("registry: the signer is not the one on record")
	// ErrSchema: the file's schema version is not one this program knows, or
	// the file is not a registry.
	ErrSchema = errors.New("registry: unknown schema version")
	// ErrStorage: the database failed. The cause is deliberately not kept.
	ErrStorage = errors.New("registry: storage failure")
)

func invalid(rule string) error { return fmt.Errorf("%w: %s", ErrInvalid, rule) }
func exists(rule string) error  { return fmt.Errorf("%w: %s", ErrExists, rule) }

// isOurs reports whether err is one of this package's own errors.
func isOurs(err error) bool {
	for _, s := range []error{ErrNotFound, ErrExists, ErrInUse, ErrInvalid, ErrHeldBack,
		ErrClockBehind, ErrSignerChanged, ErrSchema, ErrStorage} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// Registry is an open registry file. Its methods may be called from several
// goroutines; they run one after another.
type Registry struct {
	db *sql.DB
}

// schemaV1 is the version-1 schema text. A fresh file is created from it and
// then migrated, so a fresh file and an upgraded one are the same.
const schemaV1 = `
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
) WITHOUT ROWID;
CREATE TABLE blue (
  name TEXT PRIMARY KEY,
  red TEXT NOT NULL REFERENCES red(name),
  portal_key TEXT NOT NULL UNIQUE,
  certificate_key TEXT NOT NULL,
  authority TEXT NOT NULL,
  account TEXT NOT NULL,
  formats TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE name (
  name TEXT PRIMARY KEY,
  blue TEXT NOT NULL REFERENCES blue(name),
  kind TEXT NOT NULL,
  mode TEXT NOT NULL,
  port INTEGER NOT NULL,
  account_name TEXT,
  account_uid INTEGER,
  state TEXT NOT NULL,
  generation INTEGER NOT NULL,
  added INTEGER NOT NULL
) WITHOUT ROWID;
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
`

// Open opens the registry file in dir, creating it, with mode 0600 and the
// current schema, if dir has none. A file of schema version 1 to 10 is
// upgraded to version 11 in one transaction. It refuses with ErrSchema a file whose
// schema version it does not know (including a higher one). The file is kept with a rollback journal,
// full synchronisation, enforced foreign keys and a busy timeout of five
// seconds.
func Open(dir *state.Dir) (*Registry, error) {
	if dir == nil {
		return nil, invalid("no state directory")
	}
	path := filepath.Join(dir.Path(), FileName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, ErrStorage
	}
	if f.Close() != nil {
		return nil, ErrStorage
	}
	u := url.URL{Scheme: "file", Path: path}
	u.RawQuery = "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(DELETE)&_pragma=synchronous(2)"
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, ErrStorage
	}
	db.SetMaxOpenConns(1)
	r := &Registry{db: db}
	if err := r.do(true, initSchema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return r, nil
}

func initSchema(t *tx) error {
	var n int
	if err := t.row(`SELECT count(*) FROM sqlite_master`).Scan(&n); err != nil {
		return ErrSchema // not a database at all
	}
	if n == 0 {
		if _, err := t.exec(schemaV1); err != nil {
			return err
		}
		return t.migrateFrom(1)
	}
	v, ok, err := t.meta("schema_version")
	if err != nil || !ok {
		return ErrSchema
	}
	switch v {
	case "1", "2", "3", "4", "5", "6", "7", "8", "9", "10":
		from, _ := strconv.Atoi(v)
		return t.migrateFrom(from)
	case strconv.Itoa(SchemaVersion):
		return nil
	}
	return ErrSchema
}

// migrateFrom takes a file of version from, 1 to 10, to the current version.
func (t *tx) migrateFrom(from int) error {
	steps := []string{migrateV1toV2, migrateV2toV3, migrateV3toV4, migrateV4toV5, migrateV5toV6, migrateV6toV7, migrateV7toV8, migrateV8toV9, migrateV9toV10, migrateV10toV11}
	for _, q := range steps[from-1:] {
		if _, err := t.exec(q); err != nil {
			return err
		}
	}
	return t.setMeta("schema_version", strconv.Itoa(SchemaVersion))
}

// migrateV1toV2 takes a version-1 file to version 2. Rows that exist already
// get the defaults: 0 for a time that was not recorded, an empty list for DNS
// that was not recorded.
const migrateV1toV2 = `
ALTER TABLE red ADD COLUMN added INTEGER NOT NULL DEFAULT 0;
ALTER TABLE red ADD COLUMN name_servers TEXT NOT NULL DEFAULT '[]';
ALTER TABLE red ADD COLUMN ds TEXT NOT NULL DEFAULT '[]';
ALTER TABLE blue ADD COLUMN added INTEGER NOT NULL DEFAULT 0;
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
`

// migrateV2toV3 takes a version-2 file to version 3: the registry remembers,
// for each name, the highest generation it ever gave it, in a table that the
// removal of a name or of its machine does not touch. The generations of the
// link names that exist seed the memory.
const migrateV2toV3 = `
CREATE TABLE name_generation (
  name TEXT PRIMARY KEY,
  highest INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO name_generation(name, highest) SELECT name, generation FROM name WHERE generation > 0;
`

// migrateV3toV4 takes a version-3 file to version 4: the registry remembers
// which requests of a blue's account the admin dismissed, by machine and
// identifier.
const migrateV3toV4 = `
CREATE TABLE dismissed_request (
  blue TEXT NOT NULL REFERENCES blue(name),
  id TEXT NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (blue, id)
) WITHOUT ROWID;
`

// migrateV4toV5 takes a version-4 file to version 5: the registry remembers
// every request of a blue's account that the admin has seen, by machine
// and identifier, with the hash of its content and whether `requests`
// showed it.
const migrateV4toV5 = `
CREATE TABLE seen_request (
  blue TEXT NOT NULL REFERENCES blue(name),
  id TEXT NOT NULL,
  hash TEXT NOT NULL,
  listed INTEGER NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (blue, id)
) WITHOUT ROWID;
`

// migrateV5toV6 takes a version-5 file to version 6: a name's destination is
// a kind and a value (a port, for now, so that a Unix socket later needs no
// new column), and a wildcard has a port block for its random names. Names
// that exist are static names, each with the port it had.
const migrateV5toV6 = `
ALTER TABLE name ADD COLUMN dest_kind TEXT NOT NULL DEFAULT 'port';
ALTER TABLE name ADD COLUMN dest_value TEXT NOT NULL DEFAULT '';
UPDATE name SET dest_value = CAST(port AS TEXT);
ALTER TABLE name DROP COLUMN port;
ALTER TABLE name ADD COLUMN block_first INTEGER NOT NULL DEFAULT 0;
ALTER TABLE name ADD COLUMN block_last INTEGER NOT NULL DEFAULT 0;
`

// migrateV6toV7 takes a version-6 file to version 7: a name's mode may be any
// of the four (link, key, link,key beside open), its destination may be a
// socket (the value is the socket's name), and a name that has keys has a
// route (path, methods as one text ascending and comma-separated, largest
// body), a longest life of its keys in seconds, a key generation, and a mark
// if it is a door. The memory of the highest generation ever given to a name
// holds the highest key generation too, so none is used twice. Names that
// exist have no key.
const migrateV6toV7 = `
ALTER TABLE name ADD COLUMN route_path TEXT NOT NULL DEFAULT '';
ALTER TABLE name ADD COLUMN route_methods TEXT NOT NULL DEFAULT '';
ALTER TABLE name ADD COLUMN route_max_body INTEGER NOT NULL DEFAULT 0;
ALTER TABLE name ADD COLUMN key_max_ttl INTEGER NOT NULL DEFAULT 0;
ALTER TABLE name ADD COLUMN door INTEGER NOT NULL DEFAULT 0;
ALTER TABLE name ADD COLUMN key_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE name_generation ADD COLUMN highest_key INTEGER NOT NULL DEFAULT 0;
`

// migrateV7toV8 takes a version-7 file to version 8: a blue's wildcard
// may be issued by an authority of its own under an account of its own, each
// recorded beside the machine's first pair. Both are empty until set, and an
// empty one means the wildcard uses the machine's own authority and account.
const migrateV7toV8 = `
ALTER TABLE blue ADD COLUMN wildcard_authority TEXT NOT NULL DEFAULT '';
ALTER TABLE blue ADD COLUMN wildcard_account TEXT NOT NULL DEFAULT '';
`

// migrateV8toV9 takes a version-8 file to version 9: an unlisted portal (a
// fixed row with door set) always has an account of its own. One that has
// none takes the account, by name and number, of the wildcard row of its
// machine. Nothing else changes.
const migrateV8toV9 = `
UPDATE name SET
  account_name = (SELECT w.account_name FROM name w WHERE w.blue = name.blue AND w.kind = 'wildcard'),
  account_uid = (SELECT w.account_uid FROM name w WHERE w.blue = name.blue AND w.kind = 'wildcard')
WHERE kind = 'fixed' AND door = 1 AND account_name IS NULL;
`

// migrateV9toV10 takes a version-9 file to version 10: an unlisted portal
// records the identifier of the request it was made from, empty for every
// other row. A machine has at most one row for each identifier. The memory
// of a machine's requests marks each one that was approved, and keeps the
// mark after the portal it made is closed; no request remembered before is
// marked.
const migrateV9toV10 = `
ALTER TABLE name ADD COLUMN request_id TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX name_request ON name(blue, request_id) WHERE request_id <> '';
ALTER TABLE seen_request ADD COLUMN approved INTEGER NOT NULL DEFAULT 0;
`

// migrateV10toV11 takes a version-10 file to version 11: the keys and links
// of each portal, made on the admin host (SPEC §6, "Proposed for phase N").
// A row holds a credential's identifier, its kind, the tagged hash of its
// secret (never the secret), when it was made, its expiry (0 for a key that
// has none) and its payload; a link also its uses, the life of each session,
// its idle time and since, the serial of the grant that first listed it (0
// until one has). A row goes with its portal. Nothing else changes.
const migrateV10toV11 = `
CREATE TABLE credential (
  id TEXT PRIMARY KEY, name TEXT NOT NULL REFERENCES name(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('key','link')), hash TEXT NOT NULL UNIQUE,
  made INTEGER NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL,
  since INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0,
  session INTEGER NOT NULL DEFAULT 0, idle INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE INDEX credential_name ON credential(name);
`

// Close closes the file.
func (r *Registry) Close() error {
	if r.db.Close() != nil {
		return ErrStorage
	}
	return nil
}

// tx is one open transaction on the one connection.
type tx struct {
	c *sql.Conn
}

func (t *tx) exec(q string, args ...any) (sql.Result, error) {
	return t.c.ExecContext(context.Background(), q, args...)
}
func (t *tx) row(q string, args ...any) *sql.Row {
	return t.c.QueryRowContext(context.Background(), q, args...)
}
func (t *tx) rows(q string, args ...any) (*sql.Rows, error) {
	return t.c.QueryContext(context.Background(), q, args...)
}

// do runs fn in a transaction: BEGIN IMMEDIATE for a write, so two programs
// cannot interleave, plain BEGIN for a read.
func (r *Registry) do(write bool, fn func(t *tx) error) error {
	ctx := context.Background()
	c, err := r.db.Conn(ctx)
	if err != nil {
		return ErrStorage
	}
	defer c.Close()
	begin := "BEGIN"
	if write {
		begin = "BEGIN IMMEDIATE"
	}
	if _, err := c.ExecContext(ctx, begin); err != nil {
		return ErrStorage
	}
	t := &tx{c: c}
	if err := fn(t); err != nil {
		_, _ = c.ExecContext(ctx, "ROLLBACK")
		if isOurs(err) {
			return err
		}
		return ErrStorage
	}
	if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = c.ExecContext(ctx, "ROLLBACK")
		return ErrStorage
	}
	return nil
}

func (t *tx) meta(key string) (string, bool, error) {
	var v string
	err := t.row(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (t *tx) setMeta(key, value string) error {
	_, err := t.exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (t *tx) metaInt(key string, def int64) (int64, error) {
	v, ok, err := t.meta(key)
	if err != nil {
		return 0, err
	}
	if !ok {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, ErrStorage
	}
	return n, nil
}

func (t *tx) setMetaInt(key string, n int64) error {
	return t.setMeta(key, strconv.FormatInt(n, 10))
}

// scanAll runs a query and calls scan for each row.
func (t *tx) scanAll(q string, args []any, scan func(*sql.Rows) error) error {
	rs, err := t.rows(q, args...)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		if err := scan(rs); err != nil {
			return err
		}
	}
	return rs.Err()
}

func (t *tx) has(q string, args ...any) (bool, error) {
	var one int
	err := t.row(q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// printable reports whether s is printable ASCII, spaces allowed, and at most
// max bytes long.
func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func checkTime(at int64) error {
	if at <= 0 {
		return invalid("a time is seconds since 1970 and above zero")
	}
	return nil
}

func encodeFormats(f []int) string {
	s := make([]string, len(f))
	for i, v := range f {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func decodeFormats(s string) ([]int, error) {
	var out []int
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, ErrStorage
		}
		out = append(out, n)
	}
	return out, nil
}

// validFormats: one format, or two that follow each other, each at least 1.
func validFormats(f []int) bool {
	switch len(f) {
	case 1:
		return f[0] >= 1
	case 2:
		return f[0] >= 1 && f[1] == f[0]+1
	}
	return false
}

// signsFormat reports whether f holds a format this program signs.
func signsFormat(f []int) bool {
	for _, v := range f {
		if v >= grant.OldestFormat && v <= grant.Format {
			return true
		}
	}
	return false
}
