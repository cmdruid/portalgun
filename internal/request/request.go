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

	// ErrUnlistedOpen: an unlisted portal asked for with open mode.
	ErrUnlistedOpen = errors.New("request: unlisted request with open mode")
	// ErrRoute: the route is missing, present without key access, or not valid.
	ErrRoute = errors.New("request: route missing, present without key access, or not valid")
	// ErrDestination: both or neither of a port and a socket.
	ErrDestination = errors.New("request: exactly one of a port and a socket")
	// ErrSocket: the socket's name is not valid.
	ErrSocket = errors.New("request: socket name not valid")
	// ErrSocketAccount: the socket is not named after the asking account.
	ErrSocketAccount = errors.New("request: socket not named after your account")
	// ErrNameNotAllowed: the name cannot be asked for: its first label has
	// the shape of an unlisted portal's.
	ErrNameNotAllowed = errors.New("request: this name cannot be asked for")
	// ErrNoSuchRequest: no request with the identifier, or it is another
	// account's.
	ErrNoSuchRequest = errors.New("request: no such request")
)

// Spec is what an account asks for. An empty Name is an unlisted portal.
// Exactly one of Port and Socket is set. Route is present exactly when Mode
// has key access.
type Spec struct {
	Name   names.Name
	Port   int
	Socket string
	Mode   grant.Mode
	Route  *grant.Route
}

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
		q.Route = copyRoute(q.Route)
		c.byID[id] = q
	}
	return c
}

func copyRoute(r *grant.Route) *grant.Route {
	if r == nil {
		return nil
	}
	c := *r
	c.Methods = slices.Clone(r.Methods)
	return &c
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
	// Add keeps its old rules: one destination may be asked for under
	// several names. AddSpec is the one that refuses it.
	return s.add(asker, Spec{Name: name, Port: port, Mode: mode}, false, now, rand)
}

// check is the pure rule of what a request may hold, for one asker, as a
// request is made and as one is read back: in this order, a mode that is not
// one of the four (ErrMode); an asker that cannot be a name's account
// (ErrAccount); an unlisted portal with open mode (ErrUnlistedOpen); a route
// missing, present without key access, or not valid (ErrRoute); both or
// neither of a port and a socket (ErrDestination); a socket name not valid
// (ErrSocket); a port outside 1024 to 65535 (ErrPort); a socket not named
// after the asker (ErrSocketAccount); a name whose first label has an
// unlisted portal's shape (ErrNameNotAllowed).
func check(q *grant.Request) error {
	switch {
	case !q.Mode.Known():
		return ErrMode
	case !ValidAsker(q.Account):
		return ErrAccount
	case q.Name == "" && q.Mode == grant.ModeOpen:
		return ErrUnlistedOpen
	case grant.CheckRoute(q.Mode, q.Route) != nil:
		return ErrRoute
	case (q.Port == 0) == (q.Socket == ""):
		return ErrDestination
	case q.Socket != "" && (q.Port != 0 || !grant.ValidSocketName(q.Socket)):
		return ErrSocket
	case q.Socket == "" && (q.Port < MinPort || q.Port > MaxPort):
		return ErrPort
	case q.Socket != "" && !grant.SocketNamedAfter(q.Socket, q.Account.Name):
		return ErrSocketAccount
	case q.Name != "" && grant.DoorShaped(q.Name):
		return ErrNameNotAllowed
	}
	return nil
}

// AddSpec records asker's request for what spec says, made at now, and
// returns it. Refused, in this order: what check refuses; a name that
// already has a pending request, whoever asked, or a destination (port or
// socket) the asker already has a pending request for (ErrNameAsked); an
// asker with MaxPerAccount pending (ErrAccountFull); a machine with
// MaxPending pending (ErrFull); a time before 1970 (ErrTime). The
// identifier is as Add makes it.
func (s *Store) AddSpec(asker grant.Account, spec Spec, now time.Time, rand io.Reader) (grant.Request, error) {
	return s.add(asker, spec, true, now, rand)
}

func (s *Store) add(asker grant.Account, spec Spec, oneDest bool, now time.Time, rand io.Reader) (grant.Request, error) {
	want := grant.Request{Name: spec.Name.String(), Port: spec.Port, Socket: spec.Socket, Mode: spec.Mode,
		Route: copyRoute(spec.Route), Account: asker, Made: now.Unix()}
	if err := check(&want); err != nil {
		return grant.Request{}, err
	}
	mine := 0
	for _, q := range s.byID {
		if want.Name != "" && q.Name == want.Name {
			return grant.Request{}, ErrNameAsked
		}
		if q.Account.UID == asker.UID {
			mine++
			// No test can tell this grouping from the one without the outer
			// parentheses through the exported API: only Add passes oneDest
			// false, and Add never makes a request for a socket, so the
			// socket clause is false there either way.
			if oneDest && ((want.Port != 0 && q.Port == want.Port) || (want.Socket != "" && q.Socket == want.Socket)) {
				return grant.Request{}, ErrNameAsked
			}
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
		want.ID = id
		s.byID[id] = want
		return want, nil
	}
	return grant.Request{}, ErrRandom
}

// CancelByID withdraws the request with identifier id, if caller (by
// number) made it, or whoever made it if privileged (root and blue's own
// account). Every miss, a request that does not exist and another account's,
// is ErrNoSuchRequest, so that a bystander learns nothing.
func (s *Store) CancelByID(id string, caller uint32, privileged bool) (grant.Request, error) {
	q, found := s.byID[id]
	if !found || (!privileged && q.Account.UID != caller) {
		return grant.Request{}, ErrNoSuchRequest
	}
	delete(s.byID, id)
	return q, nil
}

// DropGranted removes the requests that grant g answers, and returns them
// in ascending order of identifier:
//
//   - a request with a name, when g holds that name, whoever's it is (as
//     Drop does);
//   - any request whose identifier is the Request of an entry of g whose
//     owner (g.Owner) has the asker's number.
//
// A request whose identifier is on an entry owned by another number is not
// dropped; it is returned in foreign, in the same order, for the caller to
// log. A request that is dropped by name is never in foreign.
func (s *Store) DropGranted(g *grant.Grant) (dropped, foreign []grant.Request) {
	held := map[string]bool{}
	byRequest := map[string]*grant.Account{}
	if g != nil {
		for i := range g.Entries {
			e := &g.Entries[i]
			if e.Name != "" {
				held[e.Name] = true
			}
			if e.Request != "" {
				byRequest[e.Request] = g.Owner(e)
			}
		}
	}
	for id, q := range s.byID {
		owner, onEntry := byRequest[id]
		switch {
		case q.Name != "" && held[q.Name]:
			dropped = append(dropped, q)
			delete(s.byID, id)
		case onEntry && owner != nil && owner.UID == q.Account.UID:
			dropped = append(dropped, q)
			delete(s.byID, id)
		case onEntry:
			foreign = append(foreign, q)
		}
	}
	sortByID(dropped)
	sortByID(foreign)
	return dropped, foreign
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
		q.Route = copyRoute(q.Route)
		out = append(out, q)
	}
	sortByID(out)
	return out
}

func sortByID(qs []grant.Request) {
	slices.SortFunc(qs, func(a, b grant.Request) int { return strings.Compare(a.ID, b.ID) })
}
