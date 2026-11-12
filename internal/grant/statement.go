package grant

// Statement is the payload of a tunnel statement: the admin's word that a key
// is red's tunnel key at an address.
type Statement struct {
	Format    int    `json:"format"`
	Tunnel    string `json:"tunnel"`     // "tunnel.<zone>"
	TunnelKey string `json:"tunnel_key"` // red's Ed25519 key, as signed.PublicKey.String
	Serial    int64  `json:"serial"`
	Signed    int64  `json:"signed"`  // seconds since 1970
	Expires   int64  `json:"expires"` // seconds since 1970
}

// Validate checks s: Format as for a grant (ErrFormat); Tunnel a name whose
// first label is "tunnel" with at least one more label; TunnelKey an Ed25519
// public key in its accepted form; Serial and Signed at least 1; Expires
// after Signed.
func (s *Statement) Validate() error {
	panic("not implemented")
}

// Marshal validates s and returns its payload in the one accepted spelling.
func (s *Statement) Marshal() ([]byte, error) {
	panic("not implemented")
}

// ParseStatement reads a statement's payload, with the checks of ParseGrant
// in the same order and the limit MaxStatement.
func ParseStatement(payload []byte) (*Statement, error) {
	panic("not implemented")
}
