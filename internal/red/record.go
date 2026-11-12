package red

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
)

// statusDirName is the sub-directory of red's state that holds one record for
// each blue portal (SPEC §7).
const statusDirName = "status"

// recordFormat is the format of a status record.
const recordFormat = 1

// maxRecord is the longest record red reads: a report's envelope and the
// text around it.
const maxRecord = push.MaxReportEnvelope + 200

// errRecord is a record that is not in the one accepted spelling or breaks a
// rule. Its text holds none of the record.
var errRecord = errors.New("red: a status record is not valid")

// record is what red keeps on disk for one blue portal:
//
//	{"format":1,"last_connected":<n>,"report":<envelope>}
//
// on one line, with "report" absent if red has none. The file's name is the
// SHA-256 of the portal key's text as lower-case hex (recordName), so the key
// is not repeated in it.
type record struct {
	Format        int             `json:"format"`
	LastConnected int64           `json:"last_connected"`
	Report        json.RawMessage `json:"report,omitempty"`
}

// recordName is the name of the record of the portal with this key.
func recordName(key signed.PublicKey) string {
	sum := sha256.Sum256([]byte(key.String()))
	return hex.EncodeToString(sum[:])
}

// marshal writes r in its one spelling.
func (r *record) marshal() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

func (r *record) validate() error {
	if r.Format != recordFormat || r.LastConnected < 0 {
		return errRecord
	}
	if len(r.Report) > 0 && (len(r.Report) > push.MaxReportEnvelope || r.Report[0] != '{') {
		return errRecord
	}
	return nil
}

// parseRecord reads a record from disk strictly: the one spelling, nothing
// else. It does not judge the report; the caller opens it with the portal's
// key.
func parseRecord(b []byte) (*record, error) {
	if len(b) > maxRecord {
		return nil, errRecord
	}
	var r record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, errRecord
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errRecord
	}
	again, err := r.marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, errRecord
	}
	return &r, nil
}
