// Package registry is the admin's registry: one SQLite file that holds
// everything the admin host knows about the red gateways, the blue machines,
// their names, who held each name, what the admin has signed and what it last
// pushed (SPEC §4 "Administration on the admin host", §7, §9).
//
// # Using it
//
// Call CheckVersion on the directory first, then open it with state.Open
// and call Open on it. Every method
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

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
	_ "modernc.org/sqlite" // the driver, registered as "sqlite"
)

// FileName is the registry's file inside its state directory.
const FileName = "registry.db"

// SchemaVersion is the one schema version this program reads and writes.
const SchemaVersion = 14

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
	// ErrSchema: the file is a registry of another version of portalgun (its
	// schema version is not SchemaVersion), or not a registry. Nothing in it
	// is read or changed.
	ErrSchema = errors.New("registry: of another version of portalgun")
	// ErrStorage: the database failed. The cause is deliberately not kept.
	ErrStorage = errors.New("registry: storage failure")
)

func invalid(rule string) error { return fmt.Errorf("%w: %s", ErrInvalid, rule) }
func exists(rule string) error  { return fmt.Errorf("%w: %s", ErrExists, rule) }

// isOurs reports whether err is one of this package's own errors.
func isOurs(err error) bool {
	for _, s := range []error{ErrNotFound, ErrExists, ErrInUse, ErrInvalid, ErrHeldBack,
		ErrClockBehind, ErrSignerChanged, ErrSchema, ErrStorage, ErrNotHeldBack, ErrReleased, ErrBeforeHolding, ErrSocketsOnly} {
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

// schema is the schema text of a fresh file at SchemaVersion.
const schema = `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE red (
  name TEXT PRIMARY KEY,
  zone TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL,
  tunnel_key TEXT NOT NULL UNIQUE,
  pending INTEGER NOT NULL,
  push_attempted INTEGER NOT NULL DEFAULT 0,
  push_at INTEGER NOT NULL DEFAULT 0,
  push_outcome TEXT NOT NULL DEFAULT '',
  push_detail TEXT NOT NULL DEFAULT '',
  push_stmt_serial INTEGER NOT NULL DEFAULT 0,
  push_stmt_hash TEXT NOT NULL DEFAULT '',
  push_stmt_signed INTEGER NOT NULL DEFAULT 0,
  added INTEGER NOT NULL DEFAULT 0,
  name_servers TEXT NOT NULL DEFAULT '[]',
  ds TEXT NOT NULL DEFAULT '[]'
) WITHOUT ROWID;
CREATE TABLE blue (
  name TEXT PRIMARY KEY,
  red TEXT NOT NULL REFERENCES red(name),
  portal_key TEXT NOT NULL UNIQUE,
  certificate_key TEXT NOT NULL,
  authority TEXT NOT NULL,
  account TEXT NOT NULL,
  added INTEGER NOT NULL DEFAULT 0,
  wildcard_authority TEXT NOT NULL DEFAULT '',
  wildcard_account TEXT NOT NULL DEFAULT '',
  allow_ports INTEGER NOT NULL,
  host_confines INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE name ` + nameTable + `
CREATE TABLE history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  blue TEXT NOT NULL,
  portal_key TEXT NOT NULL,
  certificate_key TEXT NOT NULL,
  authority TEXT NOT NULL,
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
` + credentialTable

// nameTable is the table of names after its name. A row is a static name, a
// machine's wildcard, a fixed name under it (unlisted set for an unlisted
// portal), or a wildcard portal ("wildport": "*.<label>.<zone>" with a
// destination of its own, open, no route). A destination is a kind and a value: a port as
// decimal text, a socket's absolute path, or none for a wildcard. The access
// is open or restricted; a wildcard's is open. A name may have a route (path,
// methods as one text ascending and comma-separated, largest body); one
// without has an empty path and methods and a body of 0.
const nameTable = `(
  name TEXT PRIMARY KEY,
  blue TEXT NOT NULL REFERENCES blue(name),
  kind TEXT NOT NULL CHECK (kind IN ('static', 'wildcard', 'fixed', 'wildport')),
  access TEXT NOT NULL,
  dest_kind TEXT NOT NULL,
  dest_value TEXT NOT NULL,
  state TEXT NOT NULL,
  added INTEGER NOT NULL,
  route_path TEXT NOT NULL,
  route_methods TEXT NOT NULL,
  route_max_body INTEGER NOT NULL,
  unlisted INTEGER NOT NULL
) WITHOUT ROWID;`

// credentialTable holds the keys and links of each portal, made on the admin
// host (SPEC §6, "Proposed for phase O"). A row holds a credential's
// identifier, its kind, the tagged hash of its secret (never the secret),
// when it was made, its expiry (0 for a key that has none) and a link's
// payload (empty for a key, which has none); a link also its uses, the life
// of each session, its idle time and since, the serial of the grant that
// first listed it (0 until one has); a key whether portalgun made it
// (minted, 0 or 1; always 0 for a link). A row goes with its portal. The
// hash is not unique here: a key's is unique for its machine, a link's in the
// registry, and AddCredential keeps both.
const credentialTable = `
CREATE TABLE credential (
  id TEXT PRIMARY KEY, name TEXT NOT NULL REFERENCES name(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('key','link')), hash TEXT NOT NULL,
  made INTEGER NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL,
  since INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0,
  session INTEGER NOT NULL DEFAULT 0, idle INTEGER NOT NULL DEFAULT 0,
  minted INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE INDEX credential_name ON credential(name);
`

// openDB opens the registry file at path, on one connection, with a
// rollback journal, full synchronisation, enforced foreign keys and a busy
// timeout of five seconds.
func openDB(path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	u.RawQuery = "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(DELETE)&_pragma=synchronous(2)"
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, ErrStorage
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// CheckVersion reads the schema version of the registry file in the
// directory dirPath without changing anything there, and is called before
// anything else touches that directory (SPEC §6, "Proposed for phase O",
// Versions). It returns nil when there is no registry file, or an empty one,
// which Open sets up as a fresh registry, and when the file's version is
// SchemaVersion; ErrSchema for a file of any other version, or one that is
// not a registry; ErrStorage when the file cannot be looked at.
//
// The file is opened read-only and immutable ("mode=ro&immutable=1"):
// SQLite then opens it with O_RDONLY, takes no lock, and neither reads nor
// creates a journal or WAL file, so a hot journal of another build is left
// as it is. It does not create the directory or the file.
//
// One case is left to Open: a file whose version cannot be read while a
// journal that is not empty lies beside it. A crash in the middle of a
// commit leaves the file torn and its journal hot, and only an ordinary open
// rolls the journal back; Open then judges the version (versionVerdict).
func CheckVersion(dirPath string) error {
	abs, err := filepath.Abs(filepath.Join(dirPath, FileName))
	if err != nil {
		return ErrStorage
	}
	fi, err := os.Lstat(abs)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil || !fi.Mode().IsRegular():
		return ErrStorage
	case fi.Size() == 0:
		return nil
	}
	ji, jerr := os.Lstat(abs + journalSuffix)
	journal := jerr == nil && ji.Mode().IsRegular() && ji.Size() > 0
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return ErrStorage
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master`).Scan(&n); err != nil {
		return versionVerdict("", err, journal) // not a database at all, or torn
	}
	if n == 0 {
		return nil // a database with nothing in it, as Open finds a fresh one
	}
	var v string
	err = db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&v)
	return versionVerdict(v, err, journal)
}

// journalSuffix is what SQLite adds to the file's name for its rollback
// journal.
const journalSuffix = "-journal"

// versionVerdict is CheckVersion's decision, from the read of the version
// (v, readErr) and whether a journal that is not empty lies beside the file.
// A version read and equal to SchemaVersion passes; one read and different is
// ErrSchema, whatever lies beside the file; a read that failed is ErrSchema,
// unless a journal that is not empty lies beside the file, when it passes so
// that Open rolls the journal back and judges the version itself.
func versionVerdict(v string, readErr error, journal bool) error {
	switch {
	case readErr == nil && v == strconv.Itoa(SchemaVersion):
		return nil
	case readErr == nil:
		return ErrSchema
	case journal:
		return nil
	}
	return ErrSchema
}

// Open opens the registry file in dir, creating it, with mode 0600 and the
// current schema, if dir has none. It never changes a file that exists: one
// of any other schema version, older or newer, or one that is not a
// registry, is refused with ErrSchema. There is no upgrade from an older
// version (SPEC §6, "Proposed for phase O").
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
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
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
		if _, err := t.exec(schema); err != nil {
			return err
		}
		return t.setMeta("schema_version", strconv.Itoa(SchemaVersion))
	}
	v, ok, err := t.meta("schema_version")
	if err != nil || !ok || v != strconv.Itoa(SchemaVersion) {
		return ErrSchema
	}
	return nil
}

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
