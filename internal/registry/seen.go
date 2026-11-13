package registry

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/cmdruid/portalgun/internal/grant"
)

// RequestMemory is what the registry remembers of a request of a blue
// portal's account, by portal and identifier (SPEC §6, "A name's account").
type RequestMemory int

const (
	// RequestUnseen: the registry has no memory of the identifier.
	RequestUnseen RequestMemory = iota
	// RequestSeen: the identifier was acted on with this very content, but
	// never shown by `request list`.
	RequestSeen
	// RequestListed: the identifier was shown by `request list` with this very
	// content.
	RequestListed
	// RequestOther: the identifier was seen with other content.
	RequestOther
)

// requestDigest is the hash of a request's content: its name, port, mode,
// account name, account number and the time it was made, each field written
// with its length so that no two contents run together. The identifier is not
// part of it. It is pure.
func requestDigest(q grant.Request) string {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	number := func(v uint64) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	field(q.Name)
	number(uint64(int64(q.Port)))
	field(string(q.Mode))
	field(q.Account.Name)
	number(uint64(q.Account.UID))
	number(uint64(q.Made))
	return hex.EncodeToString(h.Sum(nil))
}

// recallRequest is what the registry remembers of q for blue portal blue, inside a
// transaction.
func (t *tx) recallRequest(blue string, q grant.Request) (RequestMemory, error) {
	var digest string
	var listed int
	err := t.row(`SELECT hash, listed FROM seen_request WHERE blue = ? AND id = ?`, blue, q.ID).Scan(&digest, &listed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return RequestUnseen, nil
	case err != nil:
		return 0, err
	case digest != requestDigest(q):
		return RequestOther, nil
	case listed != 0:
		return RequestListed, nil
	}
	return RequestSeen, nil
}

// RecallRequest says what the registry remembers of request q of blue portal
// blue, by its identifier and its content, and records nothing. ErrNotFound if
// the blue portal is not registered; ErrInvalid for an identifier that is not
// 32 lower-case hex digits.
func (r *Registry) RecallRequest(blue string, q grant.Request) (RequestMemory, error) {
	if !ValidRequestID(q.ID) {
		return 0, invalid("a request's identifier is 32 lower-case hex digits")
	}
	var out RequestMemory
	err := r.do(false, func(t *tx) (err error) {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		out, err = t.recallRequest(blue, q)
		return err
	})
	return out, err
}

// RememberRequest records, at time at, that the admin has seen request q of
// blue portal blue, and with listed that `request list` showed it. The first
// content seen for an identifier is the one kept: a request whose identifier
// is remembered with other content changes nothing and gives RequestOther.
// It returns what is remembered after the call. ErrNotFound if the blue
// portal is not registered; ErrInvalid for an identifier of another form or a
// time not above zero. What is remembered of a portal's requests goes when
// the portal is removed.
func (r *Registry) RememberRequest(blue string, q grant.Request, listed bool, at int64) (RequestMemory, error) {
	if err := checkTime(at); err != nil {
		return 0, err
	}
	if !ValidRequestID(q.ID) {
		return 0, invalid("a request's identifier is 32 lower-case hex digits")
	}
	var out RequestMemory
	err := r.do(true, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		m, err := t.recallRequest(blue, q)
		if err != nil {
			return err
		}
		l := 0
		if listed {
			l = 1
		}
		switch m {
		case RequestUnseen:
			_, err = t.exec(`INSERT INTO seen_request(blue, id, hash, listed, at) VALUES(?,?,?,?,?)`,
				blue, q.ID, requestDigest(q), l, at)
		case RequestSeen:
			_, err = t.exec(`UPDATE seen_request SET listed = ? WHERE blue = ? AND id = ?`, l, blue, q.ID)
		default:
			out = m
			return nil
		}
		if err != nil {
			return err
		}
		out = RequestSeen
		if listed {
			out = RequestListed
		}
		return nil
	})
	return out, err
}
