package blue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
)

// memoryFile is blue's memory in its state directory: what it last accepted,
// its time floor, its refusals, when its state was created and how many
// alarms it has raised, and how many displacements red has told of (SPEC §4).
const (
	memoryFile = "memory.json"
	maxMemory  = 4 << 10
)

// grantFile and statementFile hold, in the state directory, the envelopes
// of the grant and of the statement blue last accepted (SPEC §7), as red
// sent them. Each is written before the memory file, and read once, at
// start (loadStored). A statement's is written before its acceptance takes
// effect; a grant that cannot be written is in force all the same, and is
// written later (acceptGrant, recordPass). An envelope holds its
// payload in base64 and a signature, which the limits leave room for.
const (
	grantFile          = "grant.envelope"
	statementFile      = "statement.envelope"
	maxStoredGrant     = grant.MaxGrant/3*4 + 4<<10
	maxStoredStatement = grant.MaxStatement/3*4 + 4<<10
)

// errMemory is returned by New for a memory file that cannot be trusted.
// Starting from nothing would forget the serial numbers, so blue does not.
var errMemory = errors.New("blue: the memory file in the state directory cannot be read")

// memory is the content of memoryFile.
type memory struct {
	Grant       grant.Accepted `json:"grant"`
	Statement   grant.Accepted `json:"statement"`
	Floor       int64          `json:"floor"` // the floor's value when written, seconds since 1970
	Refused     uint64         `json:"refused"`
	LastRefusal *grant.Refusal `json:"last_refusal,omitempty"`
	// StateCreated is blue's time when the state was created, seconds since
	// 1970. A file written before this field existed has none; New sets it
	// at the next start and it is kept for ever after.
	StateCreated int64 `json:"state_created,omitempty"`
	// Alarms counts the alarms raised since the state was created.
	Alarms uint64 `json:"alarms,omitempty"`
	// Displacements counts the displacements red has told of since the
	// state was created.
	Displacements uint64 `json:"displacements,omitempty"`
	// GrantSigned is the signing time of the grant blue last accepted,
	// seconds since 1970, or 0 if it has accepted none: what the
	// grant-overdue alarm is judged by. A file written before this field
	// existed has none; it is taken from the stored grant at the next start.
	GrantSigned int64 `json:"grant_signed,omitempty"`
	// LinksFrom is the serial below which blue refuses links: its record of
	// spent uses was lost after a grant of a lower serial listed them (SPEC
	// §6, "Proposed for phase N", N-30). 0 for none. It only goes up. The
	// links file carries it too, so that losing either file alone keeps it.
	LinksFrom int64 `json:"links_from,omitempty"`
	// LinksConfirmed is how many uses the links file had counted when blue
	// last counted one (link.Store.Confirmed), written before that use's
	// session cookie is sent: a links file that holds fewer is from an
	// older moment, and its record of spent uses is not trusted.
	LinksConfirmed int64 `json:"links_confirmed,omitempty"`
	// LinksLost says that the record of spent uses was lost before blue had
	// recorded any grant: the first grant accepted sets LinksFrom past its
	// own serial, and clears it.
	LinksLost bool `json:"links_lost,omitempty"`
}

// memoryOnFile is memory as read from memoryFile: a file written by the
// programs of phase M holds, in its grant, an oldest_format, which is read
// and dropped (SPEC §6, "Proposed for phase N", N-29); it is never written
// again. Only format 3 is read (grant.ParseGrant), so it has nothing left to
// guard. The grant's serial number, hash and signing time stand: the memory
// stays the floor below which no grant is taken.
type memoryOnFile struct {
	memory
	Grant struct {
		grant.Accepted
		OldestFormat int `json:"oldest_format,omitempty"`
	} `json:"grant"`
}

// loadMemory reads the memory in dir, and says whether the file was
// missing. A missing file is an empty memory; a file that is too large, does
// not parse strictly, or holds an impossible value is an error.
func loadMemory(dir *state.Dir) (memory, bool, error) {
	data, err := dir.Read(memoryFile, maxMemory)
	if errors.Is(err, fs.ErrNotExist) {
		return memory{}, true, nil
	}
	if err != nil {
		return memory{}, false, fmt.Errorf("%w: %w", errMemory, err)
	}
	var f memoryOnFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return memory{}, false, errMemory
	}
	if _, err := dec.Token(); err != io.EOF {
		return memory{}, false, errMemory
	}
	m := f.memory
	m.Grant = f.Grant.Accepted
	if !m.valid() || f.Grant.OldestFormat < 0 {
		return memory{}, false, errMemory
	}
	return m, false, nil
}

// valid reports whether m holds only values blue itself could have written.
func (m memory) valid() bool {
	if m.Grant.Serial < 0 || m.Statement.Serial < 0 || m.Floor < 0 || m.StateCreated < 0 || m.GrantSigned < 0 || m.LinksFrom < 0 || m.LinksConfirmed < 0 {
		return false
	}
	if (m.Grant.Serial == 0) != (m.Grant.Hash == "") || (m.Statement.Serial == 0) != (m.Statement.Hash == "") {
		return false
	}
	if r := m.LastRefusal; r != nil {
		if (r.What != "grant" && r.What != "statement") || !fixedText(r.Reason) || m.Refused == 0 {
			return false
		}
	}
	return true
}

// fixedText reports whether s is 1 to 100 printable ASCII bytes, the form of
// a recorded reason.
func fixedText(s string) bool {
	if len(s) < 1 || len(s) > 100 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// encode returns m as it is written to memoryFile.
func (m memory) encode() ([]byte, error) {
	return json.Marshal(m)
}
