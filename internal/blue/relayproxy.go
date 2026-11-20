package blue

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The certificate authority through the gateway ("Proposed for phase P",
// D-12, blue's side). In Run every request of the certificate library's
// issuer goes through the gateway's CONNECT relay on its port 80, dialled by
// address (Config.Relay): the issuer's HTTPProxy is relayProxy, and nothing
// else. TLS with the authority is end to end, verified by the authority's
// roots: the gateway sees ciphertext. There is no direct way and no
// fallback, and no environment variable is read (the library's default,
// http.ProxyFromEnvironment, is replaced).

var (
	// errNoRelay: Run was given no relay address; no request leaves.
	errNoRelay = errors.New("blue: no relay address; the authority is reached only through the gateway")
	// errRelayHost: the request is not one the relay may carry: not https
	// to port 443 of a host the grant in force lists in its authorities.
	errRelayHost = errors.New("blue: the authority's host is not one the grant in force lists")
)

// relayPrefix begins the bytes a relay credential signs.
const relayPrefix = "portalgun-relay|"

// relayNonceSize is the bytes of a credential's nonce.
const relayNonceSize = 16

// relayNonce is the nonce of one credential: drawn from crypto/rand for it
// alone, so that the gateway takes each credential once.
type relayNonce [relayNonceSize]byte

// relaySigned is the wire's signed string (SPEC §10, "The relay request"):
// the ASCII bytes "portalgun-relay|<host>|<minute>|<nonce>", with host the
// CONNECT host exactly as sent (lower case, no port, no trailing dot),
// minute the decimal unix minute and nonce its 16 bytes as base64url, no
// padding (22 characters), no newline. It and relayProxyURL are the only
// places the relay's encoding is written.
func relaySigned(host string, minute int64, nonce relayNonce) []byte {
	return []byte(relayPrefix + host + "|" + strconv.FormatInt(minute, 10) + "|" + signed.EncodeText(nonce[:]))
}

// relayProxyURL is the wire's credential, as the gateway reads it: the
// proxy address for one request,
// "http://<machine key>:<minute>.<nonce>.<signature>@<relay address>", with
// the machine key as the pushed file spells it (base64url of its 32 bytes,
// no padding, 43 characters), the minute and nonce relaySigned was signed
// for, in decimal and base64url (22 characters), and the signature as
// base64url, no padding (86 characters). Go's transport sends it on the
// CONNECT, once, as "Proxy-Authorization: Basic <standard base64, padded,
// of key:minute.nonce.signature>".
func relayProxyURL(relay netip.AddrPort, machineKey string, minute int64, nonce relayNonce, sig []byte) *url.URL {
	return &url.URL{
		Scheme: "http",
		User:   url.UserPassword(machineKey, strconv.FormatInt(minute, 10)+"."+signed.EncodeText(nonce[:])+"."+signed.EncodeText(sig)),
		Host:   relay.String(),
	}
}

// unixMinute is floor(unix seconds / 60).
func unixMinute(t time.Time) int64 {
	s := t.Unix()
	m := s / 60
	if s%60 < 0 {
		m--
	}
	return m
}

// relayHost is the rule of which requests the relay carries (D-12.1): an
// https address whose host is a name in canonical form (names.Parse: lower
// case, no trailing dot, no address literal), whose port is absent or 443,
// with no user information, and which authorities, the grant in force's
// list, holds. It returns the host, which is then the CONNECT host exactly.
func relayHost(u *url.URL, authorities []string) (string, bool) {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return "", false
	}
	host := u.Hostname()
	if port := u.Port(); port != "" && port != "443" {
		return "", false
	}
	if u.Host != host && u.Host != host+":443" {
		return "", false
	}
	if _, err := names.Parse(host); err != nil {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		// A name in form, but an address: never a CONNECT host.
		return "", false
	}
	if !slices.Contains(authorities, host) {
		return "", false
	}
	return host, true
}

// relayProxy is the issuer's HTTPProxy: for each request, the relay's
// address with a new credential, signed by the machine key for blue's
// minute and a nonce of its own, which the gateway takes once; an error,
// and so a failed request, for a request relayHost refuses or when there
// is no relay. It never returns nil, which would mean a direct connection.
//
// Go's transport asks it only when it has no connection to the host to
// use: the authority's connection, HTTP/2, is kept by the host's name and
// carries every request after the first while it lives. So a credential is
// made for each connection, which is what the gateway counts
// (TestRelayBurstWithinLimits). An authority that spoke only HTTP/1.1
// would cost a connection for each request.
func (p *portal) relayProxy(req *http.Request) (*url.URL, error) {
	if !p.cfg.Relay.IsValid() {
		return nil, errNoRelay
	}
	var authorities []string
	if g := p.inForce(); g != nil {
		authorities = g.Authorities
	}
	ru := req.URL
	if ru != nil && ru.Port() != "" && slices.ContainsFunc(p.cfg.RelayTestPorts, func(tp uint16) bool { return ru.Port() == strconv.Itoa(int(tp)) }) {
		// A test world's authority on its own port (Config.RelayTestPorts):
		// judged as the same address on 443 would be.
		c := *ru
		c.Host = ru.Hostname()
		ru = &c
	}
	host, ok := relayHost(ru, authorities)
	if !ok {
		return nil, errRelayHost
	}
	var nonce relayNonce
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	now := unixMinute(p.timeNow())
	sig := ed25519.Sign(p.keys.portal, relaySigned(host, now, nonce))
	return relayProxyURL(p.cfg.Relay, p.pub.Portal.String(), now, nonce, sig), nil
}
