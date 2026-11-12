package registry

import (
	"database/sql"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// MaxAllocate is the most serial numbers one call to Allocate gives.
const MaxAllocate = 10000

// Signing is what the registry remembers about signing.
type Signing struct {
	// LastSerial is the last serial number issued; 0 before the first.
	LastSerial int64
	// Newest is the newest signing time recorded; 0 before the first.
	Newest int64
	// SignerKind is a short word such as "file" or "tpm"; empty until
	// SetSigner has been called.
	SignerKind string
	// SignerKey is the admin's ECDSA P-256 public key as
	// signed.PublicKey.String; empty until SetSigner has been called.
	SignerKey string
}

// GetSigning returns the signing state.
func (r *Registry) GetSigning() (Signing, error) {
	var s Signing
	err := r.do(false, func(t *tx) error {
		var err error
		if s.LastSerial, err = t.metaInt("last_serial", 0); err != nil {
			return err
		}
		if s.Newest, err = t.metaInt("newest_signed", 0); err != nil {
			return err
		}
		if s.SignerKind, _, err = t.meta("signer_kind"); err != nil {
			return err
		}
		s.SignerKey, _, err = t.meta("signer_key")
		return err
	})
	return s, err
}

func validSignerKind(k string) bool {
	if len(k) < 1 || len(k) > 16 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if !(k[i] >= 'a' && k[i] <= 'z' || k[i] >= '0' && k[i] <= '9') {
			return false
		}
	}
	return true
}

// SetSigner records which kind of key the admin signs with and its public key
// (SPEC §12). The first call records them. A later call with the same kind and
// key does nothing; one with a different kind or key returns
// ErrSignerChanged and changes nothing. kind is 1 to 16 lower-case letters
// and digits; key is an ECDSA P-256 public key (ErrInvalid otherwise).
func (r *Registry) SetSigner(kind, key string) error {
	if !validSignerKind(kind) {
		return invalid("a signer's kind is 1 to 16 lower-case letters and digits")
	}
	k, err := signed.ParsePublicKey(signed.ECDSAP256, key)
	if err != nil {
		return invalid("the signer's key is not an ECDSA P-256 public key in its accepted form")
	}
	return r.do(true, func(t *tx) error {
		oldKind, ok, err := t.meta("signer_kind")
		if err != nil {
			return err
		}
		if ok {
			oldKey, _, err := t.meta("signer_key")
			if err != nil {
				return err
			}
			if oldKind != kind || oldKey != k.String() {
				return ErrSignerChanged
			}
			return nil
		}
		if err := t.setMeta("signer_kind", kind); err != nil {
			return err
		}
		return t.setMeta("signer_key", k.String())
	})
}

// Allocate returns n new serial numbers, ascending, for objects signed at time
// now, and records them. n is 1 to MaxAllocate. It returns ErrClockBehind
// (grant.ErrClockBehind) and records nothing if now is not later than the
// newest signing time on record: earlier is a clock that went back, and equal
// would give two pushes one signing time, so that one push's grants could be
// put beside the other's statement. Otherwise the first serial is grant.NextSerial of
// the last one issued and now, each next one follows by the same rule, and the
// newest signing time becomes the later of its old value and now. Serial
// numbers never go back, whatever the caller's clock does.
func (r *Registry) Allocate(now int64, n int) ([]int64, error) {
	if err := checkTime(now); err != nil {
		return nil, err
	}
	if n < 1 || n > MaxAllocate {
		return nil, invalid("a call allocates 1 to 10000 serial numbers")
	}
	var out []int64
	err := r.do(true, func(t *tx) error {
		last, err := t.metaInt("last_serial", 0)
		if err != nil {
			return err
		}
		newest, err := t.metaInt("newest_signed", 0)
		if err != nil {
			return err
		}
		if err := grant.CheckSigningClock(now, newest); err != nil {
			return err
		}
		// Two pushes never share a signing time (SPEC §10: red keeps a
		// grant only if it was signed at its statement's time).
		if now == newest {
			return ErrClockBehind
		}
		out = make([]int64, 0, n)
		for i := 0; i < n; i++ {
			last = grant.NextSerial(last, now)
			out = append(out, last)
		}
		if now > newest {
			newest = now
		}
		if err := t.setMetaInt("last_serial", last); err != nil {
			return err
		}
		return t.setMetaInt("newest_signed", newest)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ResetClock sets the newest signing time and the last serial number to now
// (SPEC §4 "serial numbers": a confirmed override resets both to the
// present). The caller must have had the operator confirm it: this can lower
// both numbers.
func (r *Registry) ResetClock(now int64) error {
	if err := checkTime(now); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		if err := t.setMetaInt("last_serial", now); err != nil {
			return err
		}
		return t.setMetaInt("newest_signed", now)
	})
}

// Grant lifetime limits, in seconds, and its default.
const (
	MinGrantLifetime     = 3600
	MaxGrantLifetime     = grant.MaxLifetime
	DefaultGrantLifetime = 30 * 24 * 3600
)

// GrantLifetime returns how long a new grant is valid for, in seconds. It is
// DefaultGrantLifetime (30 days) until set.
func (r *Registry) GrantLifetime() (int64, error) {
	var n int64
	err := r.do(false, func(t *tx) (err error) {
		n, err = t.metaInt("grant_lifetime", DefaultGrantLifetime)
		return err
	})
	return n, err
}

// SetGrantLifetime sets the grant lifetime in seconds, which must be from
// MinGrantLifetime (one hour) to MaxGrantLifetime (35 days); ErrInvalid
// otherwise.
func (r *Registry) SetGrantLifetime(seconds int64) error {
	if seconds < MinGrantLifetime || seconds > MaxGrantLifetime {
		return invalid("a grant's lifetime is from one hour to 35 days")
	}
	return r.do(true, func(t *tx) error { return t.setMetaInt("grant_lifetime", seconds) })
}

// Action is one line of the record of admin actions.
type Action struct {
	At   int64
	Text string
}

// MaxActionText is the longest action text, in bytes.
const MaxActionText = 500

// LogAction appends a line to the record of admin actions (SPEC §7: the
// record on the admin host is the authoritative one). text is at most
// MaxActionText bytes of printable ASCII, spaces allowed; ErrInvalid
// otherwise. The caller must not put secrets in it.
func (r *Registry) LogAction(at int64, text string) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if !printable(text, MaxActionText) {
		return invalid("an action's text is at most 500 bytes of printable ASCII")
	}
	return r.do(true, func(t *tx) error {
		_, err := t.exec(`INSERT INTO action(at, text) VALUES(?, ?)`, at, text)
		return err
	})
}

// Actions returns up to limit lines of the record, newest first (the order
// they were logged in, not by their time). limit is 1 to 10000.
func (r *Registry) Actions(limit int) ([]Action, error) {
	if limit < 1 || limit > 10000 {
		return nil, invalid("a limit is 1 to 10000")
	}
	var out []Action
	err := r.do(false, func(t *tx) error {
		return t.scanAll(`SELECT at, text FROM action ORDER BY id DESC LIMIT ?`, []any{limit}, func(rs *sql.Rows) error {
			var a Action
			err := rs.Scan(&a.At, &a.Text)
			out = append(out, a)
			return err
		})
	})
	return out, err
}
