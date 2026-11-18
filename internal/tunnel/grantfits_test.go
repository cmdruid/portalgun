package tunnel

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// Proves SPEC §6 ("Proposed for phase O"): the tunnel's largest message is
// 720,000 bytes (O-11), and a grant message whose envelope holds a payload
// of grant.MaxGrant bytes, the most any valid grant has, signed by the
// admin's key, fits in it, with room to spare, and reads back whole.
func TestLargestGrantFitsAMessage(t *testing.T) {
	if MaxMessage != 720_000 {
		t.Fatalf("MaxMessage is %d", MaxMessage)
	}
	pem, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := signed.ECDSASignerFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	// Any bytes of the right length: the envelope encodes them alike.
	payload := []byte(strings.Repeat("~", grant.MaxGrant))
	env, err := signed.Seal(signed.Grant, payload, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signed.Open(signed.Grant, env, admin.Public(), grant.MaxGrant); err != nil {
		t.Fatalf("the envelope does not open at the grant's limit: %v", err)
	}
	b, err := EncodeMessage(Message{Type: TypeGrant, Envelope: env})
	if err != nil {
		t.Fatalf("a grant of %d bytes: %v", grant.MaxGrant, err)
	}
	t.Logf("a grant of %d bytes: envelope %d bytes, message %d bytes, of %d", grant.MaxGrant, len(env), len(b), MaxMessage)
	if len(b) > MaxMessage*95/100 {
		t.Fatalf("the message is %d bytes; more than 95%% of %d", len(b), MaxMessage)
	}
	body, err := readFrame(bytes.NewReader(frame(b)))
	if err != nil {
		t.Fatalf("the framed message is not read: %v", err)
	}
	got, err := DecodeMessage(body)
	if err != nil || got.Type != TypeGrant || !bytes.Equal(got.Envelope, env) {
		t.Fatalf("read back: %v", err)
	}
}
