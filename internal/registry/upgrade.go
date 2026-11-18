package registry

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
)

// SocketMapping gives a socket portal's socket, recorded by an old name in
// the shared socket directory of earlier versions, its absolute path. It
// applies to that old name on every machine.
type SocketMapping struct {
	Old, Path string
}

// Upgraded is what Upgrade did, or why it did nothing.
type Upgraded struct {
	// Kept are the names the upgraded file holds, by name.
	Kept []Name
	// Unmapped, with ErrUnmapped, are the old socket names that need a
	// SocketMapping, sorted, each once. They come from the file itself.
	Unmapped []string
}

// upgradeFault, when not nil, is called inside Upgrade's transaction right
// after the names are copied to the new table; an error it returns makes
// Upgrade fail there. Only tests set it, to prove that an interrupted
// upgrade leaves the file as it was. It is the one exception to the rule
// against package-level state: it is unexported; only this package's own
// tests assign it; it is never read concurrently, because no test in the
// package runs in parallel (a test of the package fails if one calls
// t.Parallel); and no program can reach it.
var upgradeFault func() error

// The statements of the upgrade from version 11, in order. A file of
// version 10 first gets credentialTable. Foreign keys are off while they
// run, so that dropping the old table of names deletes no credential.
var upgradeSteps = []string{
	// Credentials of a random name, which no program makes, then the random
	// names themselves.
	`DELETE FROM credential WHERE name IN (SELECT name FROM name WHERE kind = 'random')`,
	`DELETE FROM name WHERE kind = 'random'`,
	// The table of names without the account, its generations, the port
	// block and the request it was made from: a new table, the rows copied,
	// the old one dropped with its index, the new one renamed.
	`DROP INDEX name_request`,
	`CREATE TABLE name_new ` + nameTable,
	copyNames,
	`DROP TABLE name`,
	`ALTER TABLE name_new RENAME TO name`,
	// What requests and generations kept.
	`DROP TABLE name_generation`,
	`DROP TABLE seen_request`,
	`DROP TABLE dismissed_request`,
	// The formats a gateway and a machine stated: there is one format, and
	// nothing reads them. Plain columns, no key, index or constraint.
	`ALTER TABLE red DROP COLUMN formats`,
	`ALTER TABLE blue DROP COLUMN formats`,
	// Reports of the old format: each machine reports again within minutes.
	`DELETE FROM report`,
}

// copyNames is the step of upgradeSteps after which upgradeFault is called.
const copyNames = `INSERT INTO name_new(` + nameCols + `) SELECT ` + nameCols + ` FROM name`

// Upgrade takes the registry file in dir from schema version 10 or 11 to
// SchemaVersion, in one transaction, giving each socket portal whose socket
// is an old name its path from sockets. It drops the name's account, its
// generations, the port block, the request it was made from, the tables of
// requests and generations, the names of kind random, the formats columns of gateways and machines and the stored reports,
// and keeps every other row of every table byte for byte. A file of version
// 10 gets an empty table of credentials; the credentials of a file of
// version 11 are kept.
//
// Nothing is changed when it refuses: ErrNotFound if dir holds no registry
// file; ErrUpgraded for a file at SchemaVersion; ErrSchemaTooOld for one of
// version 1 to 9; ErrSchema for any other; ErrInvalid (see PlanSockets) for
// sockets that break a rule; ErrUnmapped, with Upgraded.Unmapped, when a
// socket portal's old name has no mapping; ErrInvalid when the result would
// have a public portal and one that is not public lead to one socket on one
// machine, or when a row refers to one that does not exist.
func Upgrade(dir *state.Dir, sockets []SocketMapping) (Upgraded, error) {
	if dir == nil {
		return Upgraded{}, invalid("no state directory")
	}
	path := filepath.Join(dir.Path(), FileName)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Upgraded{}, ErrNotFound
	}
	if err != nil || !fi.Mode().IsRegular() {
		return Upgraded{}, ErrStorage
	}
	db, err := openDB(path)
	if err != nil {
		return Upgraded{}, err
	}
	defer db.Close()
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		return Upgraded{}, ErrStorage
	}
	defer c.Close()
	// Foreign keys are switched off outside a transaction, and back on for
	// the connection once it is over.
	if _, err := c.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return Upgraded{}, ErrStorage
	}
	defer c.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	if _, err := c.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return Upgraded{}, ErrStorage
	}
	t := &tx{c: c}
	out, err := t.upgrade(sockets)
	if err != nil {
		_, _ = c.ExecContext(ctx, `ROLLBACK`)
		if !isOurs(err) {
			err = ErrStorage
		}
		return out, err
	}
	if _, err := c.ExecContext(ctx, `COMMIT`); err != nil {
		_, _ = c.ExecContext(ctx, `ROLLBACK`)
		return Upgraded{}, ErrStorage
	}
	return out, nil
}

func (t *tx) upgrade(sockets []SocketMapping) (Upgraded, error) {
	v, ok, err := t.meta("schema_version")
	if err != nil || !ok {
		return Upgraded{}, ErrSchema
	}
	switch judgeVersion(v) {
	case nil:
		return Upgraded{}, ErrUpgraded
	case ErrSchemaTooOld:
		return Upgraded{}, ErrSchemaTooOld
	case ErrSchema:
		return Upgraded{}, ErrSchema
	}
	var values []string
	err = t.scanAll(`SELECT DISTINCT dest_value FROM name WHERE dest_kind = ? AND kind IN (?, ?)`,
		[]any{string(DestSocket), string(KindStatic), string(KindFixed)}, func(rs *sql.Rows) error {
			var s string
			if err := rs.Scan(&s); err != nil {
				return err
			}
			values = append(values, s)
			return nil
		})
	if err != nil {
		return Upgraded{}, err
	}
	paths, unmapped, err := PlanSockets(values, sockets)
	if err != nil {
		return Upgraded{}, err
	}
	if len(unmapped) > 0 {
		return Upgraded{Unmapped: unmapped}, ErrUnmapped
	}
	if v == "10" {
		if _, err := t.exec(credentialTable); err != nil {
			return Upgraded{}, err
		}
	}
	for _, q := range upgradeSteps {
		if _, err := t.exec(q); err != nil {
			return Upgraded{}, err
		}
		if q == copyNames && upgradeFault != nil {
			if err := upgradeFault(); err != nil {
				return Upgraded{}, err
			}
		}
	}
	for _, old := range slices.Sorted(maps.Keys(paths)) {
		if _, err := t.exec(`UPDATE name SET dest_value = ? WHERE dest_kind = ? AND dest_value = ?`,
			paths[old], string(DestSocket), old); err != nil {
			return Upgraded{}, err
		}
	}
	if mixed, err := t.has(`SELECT 1 FROM name WHERE kind IN (?, ?) GROUP BY blue, dest_kind, dest_value
		HAVING min(mode = ?) <> max(mode = ?) LIMIT 1`,
		string(KindStatic), string(KindFixed), string(grant.ModeOpen), string(grant.ModeOpen)); err != nil || mixed {
		if err != nil {
			return Upgraded{}, err
		}
		return Upgraded{}, invalid("an open name and a name that is not open cannot lead to one destination")
	}
	if broken, err := t.foreignKeysBroken(); err != nil || broken {
		if err != nil {
			return Upgraded{}, err
		}
		return Upgraded{}, invalid("a row of the registry refers to one that does not exist")
	}
	var out Upgraded
	err = t.scanAll(`SELECT `+nameCols+` FROM name ORDER BY name`, nil, func(rs *sql.Rows) error {
		n, err := scanName(rs)
		out.Kept = append(out.Kept, n)
		return err
	})
	if err != nil {
		return Upgraded{}, err
	}
	// The version last, inside the transaction.
	if err := t.setMeta("schema_version", strconv.Itoa(SchemaVersion)); err != nil {
		return Upgraded{}, err
	}
	return out, nil
}

// foreignKeysBroken reports whether any row refers to a row that does not
// exist.
func (t *tx) foreignKeysBroken() (bool, error) {
	rs, err := t.rows(`PRAGMA foreign_key_check`)
	if err != nil {
		return false, err
	}
	defer rs.Close()
	broken := rs.Next()
	return broken, rs.Err()
}

// PlanSockets is the rule of the sockets of an upgrade. values are the
// socket values of a registry's socket portals; a value that is not
// grant.ValidSocketPath is an old name, which needs a mapping, and one that
// is needs none. It returns the path for each old name mapped, and the old
// names with no mapping, sorted, each once. It is pure.
//
// Refused, each ErrInvalid with a fixed text: a mapping whose path is not
// grant.ValidSocketPath, an old name mapped twice, and a mapping whose old
// name is no socket portal's old name.
func PlanSockets(values []string, sockets []SocketMapping) (map[string]string, []string, error) {
	old := map[string]bool{}
	for _, v := range values {
		if !grant.ValidSocketPath(v) {
			old[v] = true
		}
	}
	paths := map[string]string{}
	for _, m := range sockets {
		if !grant.ValidSocketPath(m.Path) {
			return nil, nil, invalid("a socket's path is a plain absolute path of at most 256 bytes")
		}
		if _, twice := paths[m.Old]; twice {
			return nil, nil, invalid("a socket name is given a path twice")
		}
		if !old[m.Old] {
			return nil, nil, invalid("a socket name given a path is no socket portal's")
		}
		paths[m.Old] = m.Path
	}
	var unmapped []string
	for v := range old {
		if _, ok := paths[v]; !ok {
			unmapped = append(unmapped, v)
		}
	}
	slices.Sort(unmapped)
	return paths, unmapped, nil
}
