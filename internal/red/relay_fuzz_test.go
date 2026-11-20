package red

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// relayWords are the only words a parse may refuse with.
func relayParseWords() []string { return []string{relayRefuseTarget, relayRefuseCredential} }

// Proves SPEC §10: whatever CONNECT request head reaches port 80, within its 8 kB, the relay's parser takes only "<canonical name>:443" with one credential of a 43-character key, a 16-byte nonce and a 64-byte signature, and refuses with one of its fixed words, never the input (AGENTS.md rule 2).
func FuzzRelayRequest(f *testing.F) {
	key := relayVectorKey
	sig := relayVectorSig
	cred := relayVectorHeader
	f.Add([]byte("CONNECT acme-v02.api.letsencrypt.org:443 HTTP/1.1\r\nHost: acme-v02.api.letsencrypt.org:443\r\nProxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(key+":29916666."+sig)) + "\r\n\r\n"))
	f.Add([]byte("CONNECT acme-v02.api.letsencrypt.org:443 HTTP/1.1\r\nHost: acme-v02.api.letsencrypt.org:443\r\nProxy-Authorization: " + cred + "\r\n\r\n"))
	f.Add([]byte("CONNECT localhost:443 HTTP/1.1\r\nProxy-Authorization: " + cred + "\r\nProxy-Authorization: x\r\n\r\n"))
	f.Add([]byte("CONNECT [::1]:443 HTTP/1.1\r\n\r\n"))
	f.Add([]byte("CONNECT x@a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"))
	f.Add([]byte("CONNECT /a.test:443 HTTP/1.0\r\nProxy-Authorization: Basic \r\n\r\n"))
	f.Fuzz(func(t *testing.T, head []byte) {
		if len(head) > redirectMaxRead {
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		ask, word := parseRelayAsk(req.RequestURI, req.Header.Values("Proxy-Authorization"), relayPort)
		if word != "" {
			if !slices.Contains(relayParseWords(), word) {
				t.Fatalf("refusal word %q", word)
			}
			return
		}
		if _, err := names.Parse(ask.host); err != nil || req.RequestURI != ask.host+":443" {
			t.Fatalf("took target %q", req.RequestURI)
		}
		if ask.key.Algorithm() != signed.Ed25519 || len(ask.key.String()) != relayKeyText || len(ask.sig) != 64 || len(signed.EncodeText(ask.nonce[:])) != relayNonceText {
			t.Fatal("took a credential not of the one form")
		}
		if len(req.Header.Values("Proxy-Authorization")) != 1 {
			t.Fatal("took a repeated credential")
		}
	})
}

// Proves SPEC §10: whatever Proxy-Authorization value arrives, the parser takes only the one spelling of "Basic " and the base64 of "<key>:<m>.<nonce>.<signature>", which writes back to the same text, at most 256 bytes (AGENTS.md rule 2).
func FuzzRelayCredential(f *testing.F) {
	key := relayVectorKey
	sig := relayVectorSig
	const nonce = "AAECAwQFBgcICQoLDA0ODw"
	f.Add(relayVectorHeader)
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":29916666."+sig)))
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":"+sig)))
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":0."+nonce+"."+sig)))
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":0029916666."+nonce+"."+sig)))
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":29916666."+nonce+"A."+sig)))
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":29916666."+sig+"."+nonce)))
	f.Add("Basic " + base64.RawStdEncoding.EncodeToString([]byte(key+":29916666."+nonce+"."+sig)))
	f.Add("Basic " + base64.StdEncoding.EncodeToString([]byte(key+":29916666."+nonce+"."+sig+"\n")))
	f.Add("Basic Og==")
	f.Fuzz(func(t *testing.T, v string) {
		ask, ok := parseRelayCredential([]string{v})
		if !ok {
			return
		}
		m := ask.minute
		if m < 0 || m > 9999999999 {
			t.Fatalf("took minute %d", m)
		}
		back := "Basic " + base64.StdEncoding.EncodeToString([]byte(ask.key.String()+":"+strconv.FormatInt(m, 10)+"."+signed.EncodeText(ask.nonce[:])+"."+signed.EncodeText(ask.sig)))
		if back != v || len(v) > relayCredentialMax {
			t.Fatalf("took a credential not in its one spelling")
		}
	})
}

// Proves SPEC §11 ("Proposed for phase P"): whatever address a name resolves to, the relay's rule never admits loopback, private, link-local, multicast, unspecified, IPv4-mapped, or IPv6 outside global unicast (D-12.5; AGENTS.md rule 2).
func FuzzRelayAddress(f *testing.F) {
	f.Add([]byte{127, 0, 0, 1})
	f.Add([]byte{8, 8, 8, 8})
	f.Add(netip.MustParseAddr("::ffff:10.0.0.1").AsSlice())
	f.Add(netip.MustParseAddr("2606:4700::1").AsSlice())
	f.Fuzz(func(t *testing.T, b []byte) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		if relayAddress(a, nil) != "" {
			return
		}
		u := a.Unmap()
		if a.Is4In6() || u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() ||
			u.IsMulticast() || u.IsUnspecified() || u.IsInterfaceLocalMulticast() ||
			(a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a)) {
			t.Fatalf("admitted %s", a)
		}
	})
}
