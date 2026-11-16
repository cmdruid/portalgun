package registry

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// WildcardLabel returns the label of a wildcard's name "*.<label>.<zone>": its
// first label after the "*". It returns "" for a name that is not of that
// form.
func WildcardLabel(name string) string {
	rest, ok := strings.CutPrefix(name, "*.")
	if !ok {
		return ""
	}
	l, _, _ := strings.Cut(rest, ".")
	return l
}

// CheckBlock applies the rules of a port block that need nothing else (SPEC
// §8): both ends from grant.MinBlockPort to grant.MaxBlockPort, the first not
// above the last, at most grant.MaxPortBlock ports. It returns nil or
// ErrInvalid wrapped with a fixed text that names the rule broken.
func CheckBlock(first, last int) error {
	switch {
	case first < grant.MinBlockPort || last > grant.MaxBlockPort || last < grant.MinBlockPort || first > grant.MaxBlockPort:
		return invalid("a port block is within 1024 to 65535")
	case first > last:
		return invalid("a port block's first port is not above its last")
	case last-first+1 > grant.MaxPortBlock:
		return invalid("a port block holds at most 1024 ports")
	}
	return nil
}

// CheckFixed applies the rules of a fixed name's own values, which need no
// zone and no wildcard: the name valid and in canonical form, the mode one of
// the four, the port 1 to 65535. A mode that has key needs CheckFixedWith,
// for its route.
func CheckFixed(name string, mode grant.Mode, port int) error {
	return CheckFixedWith(name, NameOptions{Mode: mode, Port: port})
}

// CheckFixedWith is CheckFixed for every option of a fixed name: see
// CheckOptions. A fixed name has no account of its own. A door's own label is
// names.DoorNameLen characters of the random alphabet.
func CheckFixedWith(name string, o NameOptions) error {
	if _, err := checkNameValues(name, KindFixed, o); err != nil {
		return err
	}
	if o.Door {
		label, _, _ := strings.Cut(name, ".")
		if !names.IsRandomLabel(label, names.DoorNameLen) {
			return invalid("an unlisted portal's label is 26 random characters")
		}
	}
	return nil
}

// sameOwner reports whether a and b are the same owner: both none, or both
// the same account by name and number.
// CheckNamesHeld is the rule of how many static and fixed names a machine may
// hold: held is how many it holds now, and one more is refused when that
// would be more than grant.MaxNames (SPEC §8, "The most names a machine
// holds"). It is pure.
func CheckNamesHeld(held int) error {
	if held >= grant.MaxNames {
		return invalid(fmt.Sprintf("this machine already holds the most names a machine may (%d)", grant.MaxNames))
	}
	return nil
}

// namesHeld counts the static and fixed names of the blue, in any
// state: each is, or will be, an entry of its grant.
func (t *tx) namesHeld(blue string) (int, error) {
	var n int
	err := t.row(`SELECT COUNT(*) FROM name WHERE blue = ? AND kind IN (?, ?)`,
		blue, string(KindStatic), string(KindFixed)).Scan(&n)
	if err != nil {
		return 0, ErrStorage
	}
	return n, nil
}

// checkRoomFor refuses a new static or fixed name of the blue if it
// already holds the most a machine may.
func (t *tx) checkRoomFor(blue string) error {
	n, err := t.namesHeld(blue)
	if err != nil {
		return err
	}
	return CheckNamesHeld(n)
}

func sameOwner(a, b *grant.Account) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (t *tx) setPendingOfBlue(blue string) error {
	var red string
	if err := t.row(`SELECT red FROM blue WHERE name = ?`, blue).Scan(&red); err != nil {
		return err
	}
	return t.setPending(red)
}

// wildcardOf returns the wildcard of blue blue, and whether it has
// one.
func (t *tx) wildcardOf(blue string) (Name, bool, error) {
	w, err := scanName(t.row(`SELECT `+nameCols+` FROM name WHERE blue = ? AND kind = ?`, blue, string(KindWildcard)))
	if errors.Is(err, sql.ErrNoRows) {
		return Name{}, false, nil
	}
	return w, err == nil, err
}

// freeOfWildcard refuses a static name that is the label of a wildcard, or of
// a wildcard held back from blue b: a wildcard's label and a static
// name can never be the same word.
func (t *tx) freeOfWildcard(name string, b Blue) error {
	w := "*." + name
	if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, w); err != nil || ok {
		if err != nil {
			return err
		}
		return exists("this label is a wildcard's")
	}
	if held, err := t.heldBackFrom(w, b); err != nil || held {
		if err != nil {
			return err
		}
		return ErrHeldBack
	}
	return nil
}

// portOutsideBlock refuses a port inside the port block of the random names
// of blue blue.
func (t *tx) portOutsideBlock(blue string, port int) error {
	ok, err := t.has(`SELECT 1 FROM name WHERE blue = ? AND kind = ? AND block_first > 0 AND ? BETWEEN block_first AND block_last`,
		blue, string(KindWildcard), port)
	if err != nil {
		return err
	}
	if ok {
		return invalid("a port inside the port block of the machine's random names cannot be used")
	}
	return nil
}

// destFree applies the rules of one destination among the names of blue
// machine blue, for a new static or fixed name of kind newKind, with options o
// and owner owner (a fixed name's owner is its own account if it has one, else its wildcard's): another
// name that leads to the same port or socket must have the same owner (SPEC §8,
// "Several names may lead to one destination only when they have the same
// owner"; two static names are free to share one when either has no account),
// and an open name never shares a destination with a name that is not open,
// whichever was there first. A name's destination is the port or the socket
// it leads to, compared by kind and value.
func (t *tx) destFree(blue string, o NameOptions, owner *grant.Account, newKind Kind) error {
	w, _, err := t.wildcardOf(blue)
	if err != nil {
		return err
	}
	dk, dv := DestPort, strconv.Itoa(o.Port)
	if o.Socket != "" {
		dk, dv = DestSocket, o.Socket
	}
	return t.scanAll(`SELECT kind, mode, account_name, account_uid FROM name WHERE blue = ? AND dest_kind = ? AND dest_value = ? AND kind IN (?, ?)`,
		[]any{blue, string(dk), dv, string(KindStatic), string(KindFixed)}, func(rs *sql.Rows) error {
			var kind, mode string
			var an sql.NullString
			var au sql.NullInt64
			if err := rs.Scan(&kind, &mode, &an, &au); err != nil {
				return err
			}
			var other *grant.Account
			switch {
			case an.Valid:
				other = &grant.Account{Name: an.String, UID: uint32(au.Int64)}
			case Kind(kind) == KindFixed:
				other = w.Account
			}
			if err := CheckSharedDest(newKind, o.Mode, owner, Kind(kind), grant.Mode(mode), other); err != nil {
				return err
			}
			return nil
		})
}

// CheckSharedDest is the rule of two names of one machine that lead to one
// destination: they have the same owner (the same account, or both none),
// except that two static names may share one when either has no account; and
// they are both open or both not open. It returns nil or ErrInvalid wrapped
// with a fixed text. It is pure.
func CheckSharedDest(kindA Kind, modeA grant.Mode, accA *grant.Account, kindB Kind, modeB grant.Mode, accB *grant.Account) error {
	if kindA == KindStatic && kindB == KindStatic {
		if accA != nil && accB != nil && *accA != *accB {
			return invalid("another name of this machine with another account leads to this destination")
		}
	} else if !sameOwner(accA, accB) {
		return invalid("another name of this machine with another account leads to this destination")
	}
	if (modeA == grant.ModeOpen) != (modeB == grant.ModeOpen) {
		return invalid("an open name and a name that is not open cannot lead to one destination")
	}
	return nil
}

// AddWildcard registers the wildcard name, "*.<label>.<zone>", for blue
// blue, as pending at time at, with account as the one account that owns
// every name under it. With random names (full names, each "<label of
// names.RandomNameLen random characters>.<label>.<zone>") it adds them as
// AddRandom does, with the port block first to last, in the same
// transaction.
//
// Refused: ErrInvalid for a name that is not "*." then exactly one label
// under the zone of the blue's red, a reserved label, an
// account that breaks SPEC §6, or random names that break AddRandom's rules;
// ErrNotFound if the blue is not registered; ErrExists if the wildcard
// is registered, the machine has one, or the label is a name's; ErrHeldBack
// if the wildcard, or the label as a static name, was held by another machine
// and has not been released.
func (r *Registry) AddWildcard(name, blue string, account *grant.Account, random []string, first, last int, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if account != nil && !validAccount(*account) {
		return invalid("a name's account is a valid account name, not root or nobody, with a uid that is not 0 or 65534")
	}
	return r.do(true, func(t *tx) error {
		b, err := t.blue(blue)
		if err != nil {
			return err
		}
		if account == nil && !b.OwnAuthority() {
			return invalid("a name's account is a valid account name, not root or nobody, with a uid that is not 0 or 65534")
		}
		red, err := t.red(b.Red)
		if err != nil {
			return err
		}
		zone, err := names.Parse(red.Zone)
		if err != nil {
			return ErrStorage
		}
		rest, ok := strings.CutPrefix(name, "*.")
		if !ok {
			return invalid("a wildcard is *. and one label directly under its gateway's zone")
		}
		n, err := names.Parse(rest)
		if err != nil {
			return invalid("a wildcard is *. and one label directly under its gateway's zone")
		}
		labels, ok := n.Below(zone)
		if !ok || len(labels) != 1 {
			return invalid("a wildcard is *. and one label directly under its gateway's zone")
		}
		if names.Reserved(labels[0]) {
			return invalid("a reserved label cannot be a wildcard's")
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this wildcard is registered")
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, rest); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a static name has this label")
		}
		if _, has, err := t.wildcardOf(blue); err != nil || has {
			if err != nil {
				return err
			}
			return exists("a machine holds at most one wildcard")
		}
		for _, held := range []string{name, rest} {
			if h, err := t.heldBackFrom(held, b); err != nil || h {
				if err != nil {
					return err
				}
				return ErrHeldBack
			}
		}
		if b.OwnAuthority() {
			if err := CheckOwnAuthorityRandom(len(random), first, last); err != nil {
				return err
			}
		}
		var acct *grant.Account
		if account != nil {
			a := *account
			acct = &a
		}
		if err := t.insertName(Name{Name: name, Blue: blue, Kind: KindWildcard, Mode: grant.ModeOpen,
			Dest: Dest{Kind: DestNone}, Account: acct, State: StatePending, Added: at}); err != nil {
			return err
		}
		if len(random) == 0 {
			if first != 0 || last != 0 {
				return invalid("a port block is given with random names")
			}
			return nil
		}
		w, err := t.name(name)
		if err != nil {
			return err
		}
		return t.addRandom(w, random, first, last, at)
	})
}

// AddRandom adds random names to the wildcard of blue blue, in the
// state of the wildcard (so they are active at once if it is). Each is a full
// name, one label under the wildcard, made of names.RandomNameLen characters
// of the random alphabet. The port block first to last, which CheckBlock
// accepts, must be the one the wildcard has, or the wildcard has none yet; 0
// and 0 stand for the block it has. The block holds no port that another
// name of the machine leads to. A wildcard has at most grant.MaxRandomNames
// random names.
//
// ErrInvalid for a broken rule; ErrNotFound if the blue is not
// registered; ErrExists if a name is registered.
func (r *Registry) AddRandom(blue string, random []string, first, last int, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		b, err := t.blue(blue)
		if err != nil {
			return err
		}
		w, has, err := t.wildcardOf(blue)
		if err != nil {
			return err
		}
		if !has {
			return invalid("the machine has no wildcard")
		}
		if b.OwnAuthority() {
			return invalid(ownAuthorityRule)
		}
		return t.addRandom(w, random, first, last, at)
	})
}

func (t *tx) addRandom(w Name, random []string, first, last int, at int64) error {
	if len(random) == 0 {
		return invalid("random names are asked for by number, at least one")
	}
	switch {
	case first == 0 && last == 0:
		if w.BlockFirst == 0 {
			return invalid("a port block is needed for the first random names")
		}
		first, last = w.BlockFirst, w.BlockLast
	default:
		if err := CheckBlock(first, last); err != nil {
			return err
		}
		if w.BlockFirst != 0 && (w.BlockFirst != first || w.BlockLast != last) {
			return invalid("the wildcard's port block is another one")
		}
	}
	var have int
	if err := t.row(`SELECT count(*) FROM name WHERE blue = ? AND kind = ?`, w.Blue, string(KindRandom)).Scan(&have); err != nil {
		return err
	}
	if have+len(random) > grant.MaxRandomNames {
		return invalid("a wildcard has at most 256 random names")
	}
	if ok, err := t.has(`SELECT 1 FROM name WHERE blue = ? AND kind IN (?, ?) AND dest_kind = ? AND CAST(dest_value AS INTEGER) BETWEEN ? AND ?`,
		w.Blue, string(KindStatic), string(KindFixed), string(DestPort), first, last); err != nil || ok {
		if err != nil {
			return err
		}
		return invalid("a port block holds a port that another name of this machine leads to")
	}
	suffix := "." + strings.TrimPrefix(w.Name, "*.")
	seen := map[string]bool{}
	for _, full := range random {
		label, ok := strings.CutSuffix(full, suffix)
		if !ok || !names.IsRandomLabel(label, names.RandomNameLen) {
			return invalid("a random name is one label of sixteen random characters under the wildcard")
		}
		if seen[full] {
			return invalid("a random name is listed once")
		}
		seen[full] = true
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, full); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this name is registered")
		}
	}
	for _, full := range random {
		if err := t.insertName(Name{Name: full, Blue: w.Blue, Kind: KindRandom, Mode: grant.ModeOpen,
			Dest: Dest{Kind: DestNone}, State: w.State, Added: at}); err != nil {
			return err
		}
	}
	if _, err := t.exec(`UPDATE name SET block_first = ?, block_last = ? WHERE name = ?`, first, last, w.Name); err != nil {
		return err
	}
	if w.State == StateActive {
		return t.setPendingOfBlue(w.Blue)
	}
	return nil
}

// AddFixed registers a fixed name, "<label>.<wildcard label>.<zone>", under the
// registered wildcard it stands under, leading to a port. See AddFixedWith.
func (r *Registry) AddFixed(name string, mode grant.Mode, port int, at int64) error {
	return r.AddFixedWith(name, NameOptions{Mode: mode, Port: port}, at)
}

// AddFixedWith registers a fixed name, "<label>.<wildcard label>.<zone>",
// under the registered wildcard it stands under, as pending at time at, or
// active if the wildcard is. It belongs to the wildcard's machine. A chosen
// name takes the wildcard's account and has none of its own; an unlisted
// portal (o.Door) has an account of its own, o.Account. Its generations are given as AddNameWith gives
// them.
//
// Refused: ErrInvalid for a name that is not valid and canonical, options
// CheckFixedWith refuses, a name that stands under no registered wildcard, a
// destination inside the wildcard's port block, or another name's with
// another owner or another openness (destFree); ErrExists if the name is
// registered.
func (r *Registry) AddFixedWith(name string, o NameOptions, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if err := CheckFixedWith(name, o); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		x, rest, ok := strings.Cut(name, ".")
		if !ok || x == "" {
			return invalid("a fixed name must stand under a wildcard that is registered")
		}
		w, err := t.name("*." + rest)
		if errors.Is(err, ErrNotFound) {
			return invalid("a fixed name must stand under a wildcard that is registered")
		}
		if err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this name is registered")
		}
		if b, err := t.blue(w.Blue); err != nil {
			return err
		} else if b.OwnAuthority() {
			if err := CheckOwnAuthorityFixed(o.Door); err != nil {
				return err
			}
		}
		if err := t.checkRoomFor(w.Blue); err != nil {
			return err
		}
		if err := t.portOutsideBlock(w.Blue, o.Port); err != nil {
			return err
		}
		if o.RequestID != "" {
			if ok, err := t.approved(w.Blue, o.RequestID); err != nil || ok {
				if err != nil {
					return err
				}
				return exists("the request was approved already")
			}
		}
		owner := w.Account
		if o.Account != nil {
			owner = o.Account
		}
		if err := t.destFree(w.Blue, o, owner, KindFixed); err != nil {
			return err
		}
		if err := t.insertOptions(name, w.Blue, KindFixed, o, o.Account, w.State, at); err != nil {
			return err
		}
		if w.State == StateActive {
			return t.setPendingOfBlue(w.Blue)
		}
		return nil
	})
}

// WildcardFor returns the registered wildcard that name would stand under:
// "*." and everything after name's first label. ErrNotFound if there is none.
func (r *Registry) WildcardFor(name string) (Name, error) {
	_, rest, ok := strings.Cut(name, ".")
	if !ok {
		return Name{}, ErrNotFound
	}
	w, err := r.GetName("*." + rest)
	if err != nil {
		return Name{}, err
	}
	if w.Kind != KindWildcard {
		return Name{}, ErrNotFound
	}
	return w, nil
}

// GetWildcard returns the wildcard of blue blue, or ErrNotFound if it
// has none or is not registered.
func (r *Registry) GetWildcard(blue string) (Name, error) {
	var out Name
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		w, has, err := t.wildcardOf(blue)
		if err != nil {
			return err
		}
		if !has {
			return ErrNotFound
		}
		out = w
		return nil
	})
	return out, err
}

// HasRequest reports whether the request with identifier id of machine blue
// was ever approved: a portal of the machine was made from it, or the memory
// of the machine's requests marks it approved, a mark that stays after that
// portal is closed and goes when the machine is removed. ErrNotFound if the blue is not registered;
// ErrInvalid for an identifier that is not 32 lower-case hex digits.
func (r *Registry) HasRequest(blue, id string) (bool, error) {
	if !ValidRequestID(id) {
		return false, invalid("a request's identifier is 32 lower-case hex digits")
	}
	var out bool
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		var err error
		out, err = t.approved(blue, id)
		return err
	})
	return out, err
}
