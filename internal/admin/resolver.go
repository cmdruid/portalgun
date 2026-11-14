package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/names"
)

// CAARecord is one CAA record.
type CAARecord struct {
	Flag       uint8
	Tag, Value string
}

// The errors a Resolver returns. Their texts are fixed.
var (
	// ErrNoSuchName: the name does not exist (a name error from the resolver).
	ErrNoSuchName = errors.New("admin: no such name")
	// ErrLookup: the lookup failed, or the answer was not usable.
	ErrLookup = errors.New("admin: lookup failed")
	// ErrAlias: the name is an alias (it holds a CNAME record).
	ErrAlias = errors.New("admin: the name is an alias")
	// ErrNotValidated: the resolver did not vouch for the answer (no AD
	// bit): the zone is not signed, or the resolver does not validate.
	ErrNotValidated = errors.New("admin: the resolver did not validate the answer")
)

// Resolver looks names up. Everything it returns is hostile input. An answer
// the resolver did not vouch for (validate) is ErrNotValidated.
type Resolver interface {
	// Addresses returns the address records owned by name; an empty list
	// with a nil error means the name exists and has none.
	Addresses(ctx context.Context, name names.Name) ([]netip.Addr, error)
	// CAA returns the CAA records owned by name.
	CAA(ctx context.Context, name names.Name) ([]CAARecord, error)
	// NameServers returns the name servers the zone's NS records name,
	// sorted ascending, without repeats.
	NameServers(ctx context.Context, zone names.Name) ([]names.Name, error)
	// DS returns the zone's DS records as text: the key tag, the algorithm,
	// the digest type and the digest in upper-case hex, one space between,
	// sorted ascending, without repeats.
	DS(ctx context.Context, zone names.Name) ([]string, error)
}

// ChallengeResolver is a Resolver that can also look up the delegation of a
// wildcard's challenge name. It is a separate interface because that name
// begins with an underscore, which a names.Name cannot hold: the lookup takes
// the name below it. A Resolver that is not a ChallengeResolver cannot verify
// or check a wildcard.
type ChallengeResolver interface {
	Resolver
	// ChallengeNameServers returns the name servers that the NS records
	// owned by "_acme-challenge." and name name, sorted ascending, without
	// repeats: the delegation of the challenge name. A challenge name with no
	// NS record of its own has an empty list, whether it does not exist or an
	// address record of a wildcard covers it: a wildcard record that answers
	// for the name is not a delegation. A name that does not exist at all is
	// ErrNoSuchName.
	ChallengeNameServers(ctx context.Context, name names.Name) ([]names.Name, error)
}

// The DoH client's limits.
const (
	dohTimeout   = 10 * time.Second
	dohMaxAnswer = 64 * 1024
)

// DoH is a Resolver that asks a public resolver over HTTPS (RFC 8484, POST).
type DoH struct {
	url    string
	client *http.Client
}

// NewDoH returns a DoH client for the resolver at address, which must be an
// https URL. roots are the roots to trust for it; nil means the system's.
// Redirects are not followed and no proxy is taken from the environment.
func NewDoH(address string, roots *x509.CertPool) (*DoH, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, ErrLookup
	}
	tr := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: dohTimeout,
		DisableKeepAlives:   true,
		// A transport given its own TLS settings speaks HTTP/1.1 unless told
		// otherwise, and a public resolver may answer that with 505: RFC
		// 8484 expects HTTP/2.
		ForceAttemptHTTP2: true,
	}
	return &DoH{
		url: address,
		client: &http.Client{
			Transport:     tr,
			Timeout:       dohTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// ask sends one question and returns the answer section's records owned by
// name, after checking the response answers that question. nxdomain is true
// for a name error.
func (d *DoH) ask(ctx context.Context, name names.Name, qtype uint16) (rrs []dns.RR, nxdomain bool, err error) {
	return d.askOwner(ctx, name.String(), qtype, true)
}

// askOwner is ask for an owner name given as text, which the caller has
// built from a valid name and a fixed prefix. If vouched is false the answer
// is taken without the resolver's vouching: for a name delegated to red, whose
// answer no signed zone holds.
func (d *DoH) askOwner(ctx context.Context, owner string, qtype uint16, vouched bool) (rrs []dns.RR, nxdomain bool, err error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(owner), qtype)
	q.Id = 0
	q.RecursionDesired = true
	// Ask the resolver to validate and to say so (RFC 6840 §5.7: a client
	// may ask this way without EDNS). The zone is required to be signed.
	q.AuthenticatedData = true
	wire, err := q.Pack()
	if err != nil {
		return nil, false, ErrLookup
	}
	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(wire))
	if err != nil {
		return nil, false, ErrLookup
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, false, ErrLookup
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "application/dns-message") {
		return nil, false, ErrLookup
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxAnswer+1))
	if err != nil || len(body) > dohMaxAnswer {
		return nil, false, ErrLookup
	}
	var m dns.Msg
	if m.Unpack(body) != nil {
		return nil, false, ErrLookup
	}
	if !m.Response || m.Id != q.Id || m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 {
		return nil, false, ErrLookup
	}
	qq := m.Question[0]
	if qq.Qtype != qtype || qq.Qclass != dns.ClassINET || !strings.EqualFold(dns.Fqdn(qq.Name), dns.Fqdn(owner)) {
		return nil, false, ErrLookup
	}
	// A truncated answer may leave records out, a second CAA record among
	// them, and would then pass the rule of exactly one.
	if m.Truncated {
		return nil, false, ErrLookup
	}
	switch m.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return nil, false, ErrLookup
	}
	// The answer counts only if the resolver vouches for it, a name error
	// as much as records, unless the caller asked for a name no signed zone
	// answers for.
	if vouched && !m.AuthenticatedData {
		return nil, false, ErrNotValidated
	}
	if m.Rcode == dns.RcodeNameError {
		return nil, true, nil
	}
	want := dns.Fqdn(owner)
	for _, rr := range m.Answer {
		h := rr.Header()
		if h == nil || h.Class != dns.ClassINET || !strings.EqualFold(dns.Fqdn(h.Name), want) {
			continue
		}
		if h.Rrtype == dns.TypeCNAME {
			return nil, false, ErrAlias
		}
		if h.Rrtype == qtype {
			rrs = append(rrs, rr)
		}
	}
	return rrs, false, nil
}

// Addresses asks for the A and AAAA records of name.
func (d *DoH) Addresses(ctx context.Context, name names.Name) ([]netip.Addr, error) {
	var out []netip.Addr
	nx := 0
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		rrs, nxd, err := d.ask(ctx, name, t)
		if err != nil {
			return nil, err
		}
		if nxd {
			nx++
			continue
		}
		for _, rr := range rrs {
			var ip []byte
			switch r := rr.(type) {
			case *dns.A:
				ip = r.A
			case *dns.AAAA:
				ip = r.AAAA
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	if nx == 2 {
		return nil, ErrNoSuchName
	}
	return out, nil
}

// CAA asks for the CAA records of name.
func (d *DoH) CAA(ctx context.Context, name names.Name) ([]CAARecord, error) {
	rrs, nxd, err := d.ask(ctx, name, dns.TypeCAA)
	if err != nil {
		return nil, err
	}
	if nxd {
		return nil, ErrNoSuchName
	}
	var out []CAARecord
	for _, rr := range rrs {
		if c, ok := rr.(*dns.CAA); ok {
			out = append(out, CAARecord{Flag: c.Flag, Tag: c.Tag, Value: c.Value})
		}
	}
	return out, nil
}

// NameServers asks for the NS records of zone.
func (d *DoH) NameServers(ctx context.Context, zone names.Name) ([]names.Name, error) {
	rrs, nxd, err := d.ask(ctx, zone, dns.TypeNS)
	return nsNames(rrs, nxd, err)
}

// ChallengeNameServers asks for the NS records owned by the challenge name
// under name. A record that does not have that name as its owner does not
// count (askOwner keeps only those), so an address record of a wildcard that
// covers it, or a delegation of a name above it, is no delegation of it.
// The answer comes from red, to which the name is delegated, and the
// delegation is unsigned, so no resolver can vouch for it and none is asked
// to (SPEC §8): a forged answer here can make a wildcard active whose
// certificate then cannot be obtained, and nothing more, since what binds
// issuance is the CAA record in the signed zone.
func (d *DoH) ChallengeNameServers(ctx context.Context, name names.Name) ([]names.Name, error) {
	rrs, nxd, err := d.askOwner(ctx, "_acme-challenge."+name.String(), dns.TypeNS, false)
	return nsNames(rrs, nxd, err)
}

// nsNames reads the name servers out of NS records, sorted, without repeats.
func nsNames(rrs []dns.RR, nxd bool, err error) ([]names.Name, error) {
	if err != nil {
		return nil, err
	}
	if nxd {
		return nil, ErrNoSuchName
	}
	var out []names.Name
	for _, rr := range rrs {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		n, err := names.Parse(strings.ToLower(strings.TrimSuffix(ns.Ns, ".")))
		if err != nil {
			return nil, ErrLookup
		}
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b names.Name) int { return strings.Compare(a.String(), b.String()) })
	return slices.CompactFunc(out, func(a, b names.Name) bool { return a.String() == b.String() }), nil
}

// DS asks for the DS records of zone.
func (d *DoH) DS(ctx context.Context, zone names.Name) ([]string, error) {
	rrs, nxd, err := d.ask(ctx, zone, dns.TypeDS)
	if err != nil {
		return nil, err
	}
	if nxd {
		return nil, ErrNoSuchName
	}
	var out []string
	for _, rr := range rrs {
		if ds, ok := rr.(*dns.DS); ok {
			out = append(out, strconv.Itoa(int(ds.KeyTag))+" "+strconv.Itoa(int(ds.Algorithm))+" "+
				strconv.Itoa(int(ds.DigestType))+" "+strings.ToUpper(ds.Digest))
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
