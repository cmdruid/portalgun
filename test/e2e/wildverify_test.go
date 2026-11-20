package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §8: before any grant holds a wildcard, red serving with a DNS address answers the NS question for the challenge name of a label under its zone with its own name, tunnel.<zone>, over UDP and TCP, as the admin's verification of the delegation asks it, and gives no value to a TXT question there.
func TestWildcardDelegationAnsweredBeforeGrant(t *testing.T) {
	const challenge = "_acme-challenge.later.example.test."
	port, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", port)
	w := startWorld(t, "plain-verify.example.test", withRedConfig(func(c *red.Config) { c.DNSAddr = dnsAddr }))
	// The test is over before a certificate is due (phase P, D-12).
	w.hooks.expectNoCertificate()
	testutil.Eventually(t, 10*time.Second, "red's DNS listener open with no wildcard granted", func() bool { return w.red.DNSAddr() == dnsAddr })
	for _, network := range []string{"udp", "tcp"} {
		q := new(dns.Msg)
		q.SetQuestion(challenge, dns.TypeNS)
		in, _, err := (&dns.Client{Net: network, Timeout: 5 * time.Second}).Exchange(q, dnsAddr)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if in.Rcode != dns.RcodeSuccess || !in.Authoritative || len(in.Answer) != 1 {
			t.Fatalf("%s: %v", network, in)
		}
		ns, ok := in.Answer[0].(*dns.NS)
		if !ok || !strings.EqualFold(ns.Hdr.Name, challenge) || ns.Ns != tunnelName+"." {
			t.Fatalf("%s: %v", network, in.Answer[0])
		}
		q.SetQuestion(challenge, dns.TypeTXT)
		if in, _, err = (&dns.Client{Net: network, Timeout: 5 * time.Second}).Exchange(q, dnsAddr); err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 {
			t.Fatalf("%s TXT: %v", network, in)
		}
	}
}
