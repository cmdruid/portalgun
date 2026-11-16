// Package request holds the rules of a local account's request for a name
// (SPEC §6, "A name's account") as functions with no network, no disk and
// no clock: the pending requests of one machine, what may be asked, who may
// withdraw a request, when one lapses and when one has arrived. Blue gives
// it the time and the source of random bytes, saves what Encode returns,
// and does the rest.
//
// Nothing here logs, and no error holds anything an asker sent.
package request

import (
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// The limits of SPEC §6.
const (
	// MaxPending is the most requests pending on a machine.
	MaxPending = 16
	// MaxPerAccount is the most requests pending for one account, counted
	// by its number.
	MaxPerAccount = 4
	// Lapse is how long a request stays pending: one made Lapse or more
	// ago is removed.
	Lapse = 7 * 24 * time.Hour
	// MinPort and MaxPort bound a request's port: a privileged port is
	// refused.
	MinPort = 1024
	MaxPort = 65535
	// MaxState is the largest saved state Decode accepts, in bytes.
	MaxState = 64 << 10
)

// The errors. Their texts are fixed.
var (
	// ErrMode: the mode is neither open nor link.
	ErrMode = errors.New("request: mode is not open or link")
	// ErrPort: the port is below 1024 or above 65535.
	ErrPort = errors.New("request: port is not from 1024 to 65535")
	// ErrAccount: the asker cannot be a name's account: root, nobody,
	// their numbers, or a name outside the pattern.
	ErrAccount = errors.New("request: this account cannot be a name's account")
	// ErrName: the name is the zero Name.
	ErrName = errors.New("request: no name")
	// ErrNameAsked: the name already has a pending request.
	ErrNameAsked = errors.New("request: the name already has a pending request")
	// ErrAccountFull: the asker has MaxPerAccount pending requests.
	ErrAccountFull = errors.New("request: the account has as many pending requests as it may")
	// ErrFull: the machine has MaxPending pending requests.
	ErrFull = errors.New("request: the machine has as many pending requests as it may")
	// ErrTime: the time given is before 1970.
	ErrTime = errors.New("request: the time is not after 1970")
	// ErrRandom: the source of random bytes failed.
	ErrRandom = errors.New("request: no random bytes")
	// ErrState: saved state could not be read back.
	ErrState = errors.New("request: saved state not valid")
)

// Store is the pending requests of one machine. It is not safe for use by
// more than one goroutine: blue holds a lock around it.
//
// Blue changes a store by copy, as it does the links: Clone, change the
// copy, save the copy's Encode, and only then put the copy in the old one's
// place.
type Store struct {
	byID map[string]grant.Request
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{byID: map[string]grant.Request{}} }

// Clone returns a copy that shares nothing with s.
func (s *Store) Clone() *Store {
	c := NewStore()
	for id, q := range s.byID {
		c.byID[id] = q
	}
	return c
}

// Len is how many requests are pending.
func (s *Store) Len() int { return len(s.byID) }

// ValidAsker reports whether a can be a name's account: grant's rule of an
// account (a name of the pattern, a number neither 0 nor 65534), and a name
// that is neither "root" nor "nobody", as the admin refuses them.
func ValidAsker(a grant.Account) bool {
	return grant.ValidAccount(a) == nil && a.Name != "root" && a.Name != "nobody"
}

// Add records asker's request for name, to be served on port in mode, made
// at now, and returns it. Refused, in this order: a mode other than open or
// link (ErrMode); a port outside 1024 to 65535 (ErrPort); an asker that
// cannot be a name's account (ErrAccount); the zero Name (ErrName); a name that already has a
// pending request, whoever asked (ErrNameAsked); an asker with
// MaxPerAccount pending (ErrAccountFull); a machine with MaxPending pending
// (ErrFull); a time before 1970 (ErrTime). The identifier is 16 bytes from
// rand as 32 lower-case hexadecimal digits, never one already in the store
// (ErrRandom if rand fails, or gives only identifiers in use).
func (s *Store) Add(asker grant.Account, name names.Name, port int, mode grant.Mode, now time.Time, rand io.Reader) (grant.Request, error) {
	switch {
	case mode != grant.ModeOpen && mode != grant.ModeLink:
		return grant.Request{}, ErrMode
	case port < MinPort || port > MaxPort:
		return grant.Request{}, ErrPort
	case !ValidAsker(asker):
		return grant.Request{}, ErrAccount
	case name.IsZero():
		return grant.Request{}, ErrName
	}
	mine := 0
	for _, q := range s.byID {
		if q.Name == name.String() {
			return grant.Request{}, ErrNameAsked
		}
		if q.Account.UID == asker.UID {
			mine++
		}
	}
	switch {
	case mine >= MaxPerAccount:
		return grant.Request{}, ErrAccountFull
	case len(s.byID) >= MaxPending:
		return grant.Request{}, ErrFull
	case now.Unix() < 1:
		return grant.Request{}, ErrTime
	}
	// A repeat of 128 random bits does not happen; a source that gives one
	// is asked again, a few times, and then counts as failed.
	for range 4 {
		b := make([]byte, 16)
		if _, err := io.ReadFull(rand, b); err != nil {
			return grant.Request{}, ErrRandom
		}
		id := hex.EncodeToString(b)
		if _, used := s.byID[id]; used {
			continue
		}
		q := grant.Request{ID: id, Name: name.String(), Port: port, Mode: mode, Account: asker, Made: now.Unix()}
		s.byID[id] = q
		return q, nil
	}
	return grant.Request{}, ErrRandom
}

// Cancel withdraws the request for name, if asker made it (by number), or
// whoever made it if privileged (root and blue's own account). It reports
// whether a request was withdrawn: false says the same whether there is no
// request for the name or it is another account's, so that a bystander
// learns nothing.
func (s *Store) Cancel(name names.Name, asker uint32, privileged bool) (grant.Request, bool) {
	for id, q := range s.byID {
		if q.Name != name.String() {
			continue
		}
		if !privileged && q.Account.UID != asker {
			return grant.Request{}, false
		}
		delete(s.byID, id)
		return q, true
	}
	return grant.Request{}, false
}

// Prune removes every request made Lapse or more before now, and returns
// them in ascending order of identifier.
func (s *Store) Prune(now time.Time) []grant.Request {
	limit := int64(Lapse / time.Second)
	var out []grant.Request
	for id, q := range s.byID {
		if now.Unix()-q.Made >= limit {
			delete(s.byID, id)
			out = append(out, q)
		}
	}
	sortByID(out)
	return out
}

// Drop removes the requests for the names in held (those a grant now
// holds), and returns them in ascending order of identifier.
func (s *Store) Drop(held []names.Name) []grant.Request {
	in := make(map[string]bool, len(held))
	for _, n := range held {
		in[n.String()] = true
	}
	var out []grant.Request
	for id, q := range s.byID {
		if in[q.Name] {
			delete(s.byID, id)
			out = append(out, q)
		}
	}
	sortByID(out)
	return out
}

// List returns the pending requests in ascending order of identifier, as a
// report holds them; never nil.
func (s *Store) List() []grant.Request {
	out := make([]grant.Request, 0, len(s.byID))
	for _, q := range s.byID {
		out = append(out, q)
	}
	sortByID(out)
	return out
}

func sortByID(qs []grant.Request) {
	slices.SortFunc(qs, func(a, b grant.Request) int { return strings.Compare(a.ID, b.ID) })
}
