package registry

import (
	"database/sql"
)

// ValidRequestID reports whether id is 32 lower-case hex digits, the form of
// a request's identifier (SPEC §6).
func ValidRequestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// DismissRequest records, at time at, that the admin dismissed the request
// with identifier id (32 lower-case hex digits) of blue portal blue: it is no
// longer shown. Dismissing a request twice is not an error and keeps the first
// time. Whether the portal's report holds the request is not the registry's
// to know. ErrNotFound if the blue portal is not registered; ErrInvalid for an
// identifier of another form.
func (r *Registry) DismissRequest(blue, id string, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if !ValidRequestID(id) {
		return invalid("a request's identifier is 32 lower-case hex digits")
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		_, err := t.exec(`INSERT INTO dismissed_request(blue, id, at) VALUES(?, ?, ?) ON CONFLICT(blue, id) DO NOTHING`, blue, id, at)
		return err
	})
}

// DismissedRequests returns the identifiers of the requests dismissed for
// blue portal blue, ascending. ErrNotFound if the blue portal is not
// registered.
func (r *Registry) DismissedRequests(blue string) ([]string, error) {
	var out []string
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		return t.scanAll(`SELECT id FROM dismissed_request WHERE blue = ? ORDER BY id`, []any{blue}, func(rs *sql.Rows) error {
			var id string
			if err := rs.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
			return nil
		})
	})
	return out, err
}
