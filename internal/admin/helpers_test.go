package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	testZone      = "example.test"
	testDest      = "red@example.test"
	testAuthority = "ca.example.test"
	testAccount   = "https://ca.example.test/acct/1"
	badArg        = "Bad_Name.example.test"
)

// fakeResolver answers from maps. A name with no entry is "no such name".
type fakeResolver struct {
	addrs   map[string][]netip.Addr
	addrErr map[string]error
	caa     map[string][]CAARecord
	caaErr  map[string]error
	// The zone's name servers and DS records, and the errors to give instead.
	ns, ds       []string
	nsErr, dsErr error
	// challenge holds, for a wildcard's base name "<label>.<zone>", the name
	// servers of its challenge name, "_acme-challenge." before it. A base
	// with no entry has none: the name is covered by the wildcard's address
	// record, which is no delegation. challengeErr gives an error instead.
	challenge    map[string][]string
	challengeErr map[string]error
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{
		addrs: map[string][]netip.Addr{}, addrErr: map[string]error{},
		caa: map[string][]CAARecord{}, caaErr: map[string]error{},
		challenge: map[string][]string{}, challengeErr: map[string]error{},
		ns: []string{"ns1.example.test", "ns2.example.test"},
		ds: []string{"12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"},
		// The zone's one record, which forbids every authority.
	}
}

func (f *fakeResolver) NameServers(_ context.Context, z names.Name) ([]names.Name, error) {
	if f.nsErr != nil {
		return nil, f.nsErr
	}
	var out []names.Name
	for _, s := range f.ns {
		n, err := names.Parse(s)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out, nil
}

func (f *fakeResolver) ChallengeNameServers(_ context.Context, base names.Name) ([]names.Name, error) {
	if err := f.challengeErr[base.String()]; err != nil {
		return nil, err
	}
	var out []names.Name
	for _, s := range f.challenge[base.String()] {
		n, err := names.Parse(s)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out, nil
}

func (f *fakeResolver) DS(_ context.Context, z names.Name) ([]string, error) {
	if f.dsErr != nil {
		return nil, f.dsErr
	}
	return f.ds, nil
}

func (f *fakeResolver) Addresses(_ context.Context, n names.Name) ([]netip.Addr, error) {
	if err := f.addrErr[n.String()]; err != nil {
		return nil, err
	}
	a, ok := f.addrs[n.String()]
	if !ok {
		return nil, ErrNoSuchName
	}
	return a, nil
}

func (f *fakeResolver) CAA(_ context.Context, n names.Name) ([]CAARecord, error) {
	if err := f.caaErr[n.String()]; err != nil {
		return nil, err
	}
	c, ok := f.caa[n.String()]
	if !ok {
		return nil, ErrNoSuchName
	}
	return c, nil
}

func goodCAA() CAARecord {
	return CAARecord{Tag: "issue", Value: testAuthority + "; accounturi=" + testAccount + "; validationmethods=tls-alpn-01"}
}

// publish makes the records of a static name right.
func (f *fakeResolver) publish(name string) {
	ip := netip.MustParseAddr("192.0.2.7")
	f.addrs["tunnel."+testZone] = []netip.Addr{ip}
	f.addrs[name] = []netip.Addr{ip}
	f.caa[name] = []CAARecord{goodCAA()}
}

// swapTransport lets a test change what the admin talks to.
type swapTransport struct{ inner Transport }

func (s *swapTransport) Status(ctx context.Context, d string) ([]byte, error) {
	return s.inner.Status(ctx, d)
}

func (s *swapTransport) Push(ctx context.Context, d, expect string, file []byte) ([]byte, error) {
	return s.inner.Push(ctx, d, expect, file)
}

// stmtHashOf returns the hash of the statement in a pushed file, as an
// accepted answer names it in its held field: the far end a test plays
// accepts the file, and so holds its statement. The file is the admin's own
// and is read without checking its signature.
func stmtHashOf(file []byte) string {
	var f struct {
		Statement struct {
			Payload string `json:"payload"`
		} `json:"statement"`
	}
	if err := json.Unmarshal(file, &f); err != nil {
		panic(err)
	}
	payload, ok := signed.DecodeText(f.Statement.Payload)
	if !ok {
		panic("no statement payload")
	}
	return grant.Hash(payload)
}

// transportFunc is a Transport made of a function. What a push names as the
// statement it replaces is not given to the function: it stands for a far
// end that does not look at it.
type transportFunc func(ctx context.Context, d string, file []byte) ([]byte, error)

func (f transportFunc) Push(ctx context.Context, d, _ string, file []byte) ([]byte, error) {
	return f(ctx, d, file)
}

func (f transportFunc) Status(context.Context, string) ([]byte, error) {
	return nil, errors.New("no status")
}

// redHost is a red running in this process: the real service and the
// real receiving end.
type redHost struct {
	t     *testing.T
	pub   signed.PublicKey
	state *state.Dir
	spool string
	// pushes counts the connections made to push.
	pushes atomic.Int64
	// clk is red's clock, and stop ends the running service and waits for
	// it.
	clk  *testutil.Clock
	stop func()
}

// Push runs the locked account's command as SSH would hand it over: the
// remote command's two words joined by one space.
func (h *redHost) Push(ctx context.Context, _, expect string, file []byte) ([]byte, error) {
	h.pushes.Add(1)
	var out bytes.Buffer
	err := push.Receive(ctx, push.CommandPush+" "+expect, bytes.NewReader(file), &out, h.spool,
		push.Options{Poll: 2 * time.Millisecond, Wait: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (h *redHost) Status(ctx context.Context, _ string) ([]byte, error) {
	var out bytes.Buffer
	err := push.Receive(ctx, push.CommandStatus, bytes.NewReader(nil), &out, h.spool,
		push.Options{Poll: 2 * time.Millisecond, Wait: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// startRed runs red's service on its own state and spool. clk is the admin's
// clock: red judges a pushed file by its time (SPEC §10), and the admin
// signs by its own, so the two share one.
func startRed(t *testing.T, adminKey signed.PublicKey, clk *testutil.Clock) *redHost {
	t.Helper()
	dir, err := state.Open(filepath.Join(t.TempDir(), "red"))
	if err != nil {
		t.Fatal(err)
	}
	zone, err := names.Parse(testZone)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := red.Init(dir, zone, adminKey)
	if err != nil {
		t.Fatal(err)
	}
	h := &redHost{t: t, pub: pub, state: dir, spool: filepath.Join(t.TempDir(), "spool"), clk: clk}
	h.start()
	t.Cleanup(func() { h.stop() })
	return h
}

// start runs red's service on h's state and spool, as its unit starts it.
func (h *redHost) start() {
	h.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- red.RunService(ctx, red.ServiceConfig{State: h.state, Spool: h.spool, Listener: ln, Poll: 2 * time.Millisecond, Clock: h.clk})
	}()
	var once sync.Once
	h.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				h.t.Error("red service did not stop")
			}
		})
	}
}

func (h *redHost) pushedBytes() []byte {
	b, err := h.state.Read("pushed", grant.MaxPushed)
	if err != nil {
		return nil
	}
	return b
}

func (h *redHost) open(adminKey signed.PublicKey) *grant.Pushed {
	h.t.Helper()
	b := h.pushedBytes()
	if b == nil {
		h.t.Fatal("red holds no pushed file")
	}
	p, err := grant.OpenPushed(b, adminKey, h.pub)
	if err != nil {
		h.t.Fatalf("OpenPushed: %v", err)
	}
	return p
}

// fixture is one admin directory with its fakes.
type fixture struct {
	t        *testing.T
	dir      string
	clk      *testutil.Clock
	res      *fakeResolver
	tr       *swapTransport
	red      *redHost
	adminKey signed.PublicKey
	// signer and tpm are passed as Env.Signer and Env.TPM.
	signer, tpm string
	// ssh is the program for the operator's sessions, and wait the waiter
	// between looks at a zone's records.
	ssh  string
	wait func(ctx context.Context, d time.Duration) error
	// accounts counts the authority accounts handed out: each new machine
	// has its own, and the first is testAccount.
	accounts int
	// rng is passed as Env.Rand; nil is the system's.
	rng io.Reader
	// term is passed as Env.Terminal: nil when standard input is not a
	// terminal.
	term Terminal
	// stdout, when not nil, is passed as Env.Stdout in place of the buffer
	// whose text the result holds.
	stdout io.Writer
}

// nextAccount is the authority account of the next machine.
func (f *fixture) nextAccount() string {
	f.accounts++
	return fmt.Sprintf("https://ca.example.test/acct/%d", f.accounts)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return &fixture{
		t:   t,
		dir: filepath.Join(t.TempDir(), "admin"),
		clk: testutil.NewClock(time.Unix(1_800_000_000, 0)),
		res: newFakeResolver(),
		tr:  &swapTransport{inner: transportFunc(func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("no transport") })},
	}
}

type result struct {
	code     int
	out, err string
}

func (r result) all() string { return r.out + r.err }

func (f *fixture) runIn(stdin string, args ...string) result {
	f.t.Helper()
	var out, errb bytes.Buffer
	wait := f.wait
	if wait == nil {
		// Waiting moves the test's clock on, as time would.
		wait = func(_ context.Context, d time.Duration) error { f.clk.Advance(d); return nil }
	}
	var stdout io.Writer = &out
	if f.stdout != nil {
		stdout = f.stdout
	}
	code := Run(context.Background(), Env{
		Dir: f.dir, Clock: f.clk, Resolver: f.res, Transport: f.tr, SSH: f.ssh, Wait: wait,
		Stdin: strings.NewReader(stdin), Terminal: f.term, Stdout: stdout, Stderr: &errb,
		Signer: f.signer, TPM: f.tpm, Rand: f.rng,
	}, args)
	return result{code, out.String(), errb.String()}
}

func (f *fixture) run(args ...string) result { return f.runIn("", args...) }

func (f *fixture) must(want int, args ...string) result {
	f.t.Helper()
	r := f.runIn("", args...)
	if r.code != want {
		f.t.Fatalf("%v: exit %d, want %d\nstdout: %s\nstderr: %s", args[:min(len(args), 2)], r.code, want, r.out, r.err)
	}
	return r
}

// adminKeyFromInit runs `gateway add --by-hand` and reads the admin key
// from the command it prints.
func (f *fixture) adminKeyFromInit() signed.PublicKey {
	f.t.Helper()
	r := f.must(0, "gateway", "add", "r1", testDest, "--zone", testZone, "--by-hand")
	for _, l := range strings.Split(r.out, "\n") {
		if strings.HasPrefix(l, "portal-red init ") {
			fields := strings.Fields(l)
			k, err := signed.ParsePublicKey(signed.ECDSAP256, fields[len(fields)-1])
			if err != nil {
				f.t.Fatalf("admin key: %v", err)
			}
			return k
		}
	}
	f.t.Fatal("no portal-red command printed")
	return signed.PublicKey{}
}

// initRed registers red "r1" on a running in-process red whose admin key is
// the admin's own, or adminOverride.
func (f *fixture) initRed(adminOverride *signed.PublicKey) {
	f.t.Helper()
	f.adminKey = f.adminKeyFromInit()
	key := f.adminKey
	if adminOverride != nil {
		key = *adminOverride
	}
	f.red = startRed(f.t, key, f.clk)
	f.tr.inner = f.red
	f.must(0, "gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", f.red.pub.String())
}

// pairString makes the pairing string of a new blue.
// Most tests open portals on ports: the machine is set up with
// --allow-ports, on a host that confines it.
func (f *fixture) pairString() (string, ed25519.PublicKey) {
	f.t.Helper()
	return f.pairStringWith(true, true)
}

// pairStringWith is pairString of a machine set up with --allow-ports when
// allowPorts, and with --allow-unconfined unless hostConfines.
func (f *fixture) pairStringWith(allowPorts, hostConfines bool) (string, ed25519.PublicKey) {
	f.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := signed.Ed25519Signer(priv)
	if err != nil {
		f.t.Fatal(err)
	}
	fp := make([]byte, 32)
	rand.Read(fp)
	p := pairing.Pair{
		Format: pairing.PairFormat, PortalKey: s.Public().String(), CertificateKey: signed.EncodeText(fp),
		Authority: testAuthority, Account: f.nextAccount(), AllowPorts: allowPorts, HostConfines: hostConfines,
	}
	text, err := p.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	return text, pub
}

// machineAdd runs `machine add <name> --gateway r1` with text, a pairing
// string, on standard input (D-2a).
func (f *fixture) machineAdd(name, text string) result {
	f.t.Helper()
	return f.runIn(text+"\n", "machine", "add", name, "--gateway", "r1")
}

// mustMachineAdd is machineAdd, which must exit with want.
func (f *fixture) mustMachineAdd(want int, name, text string) result {
	f.t.Helper()
	r := f.machineAdd(name, text)
	if r.code != want {
		f.t.Fatalf("machine add: exit %d, want %d\nstdout: %s\nstderr: %s", r.code, want, r.out, r.err)
	}
	return r
}

// issuerAccount runs `machine issuer-account <name>` with line on standard
// input (D-2a).
func (f *fixture) issuerAccount(name, line string) result {
	f.t.Helper()
	return f.runIn(line+"\n", "machine", "issuer-account", name)
}

// mustIssuerAccount is issuerAccount, which must exit with want.
func (f *fixture) mustIssuerAccount(want int, name, line string) result {
	f.t.Helper()
	r := f.issuerAccount(name, line)
	if r.code != want {
		f.t.Fatalf("machine issuer-account: exit %d, want %d\nstdout: %s\nstderr: %s", r.code, want, r.out, r.err)
	}
	return r
}

func (f *fixture) addBlue(name string) signed.PublicKey {
	f.t.Helper()
	text, _ := f.pairString()
	if r := f.machineAdd(name, text); r.code != 0 {
		f.t.Fatalf("machine add: exit %d\nstdout: %s\nstderr: %s", r.code, r.out, r.err)
	}
	p, err := pairing.ParsePair(text)
	if err != nil {
		f.t.Fatal(err)
	}
	k, err := signed.ParsePublicKey(signed.Ed25519, p.PortalKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return k
}

// withReg runs fn with the registry open, between runs.
func (f *fixture) withReg(fn func(r *registry.Registry)) {
	f.t.Helper()
	d, err := state.Open(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	r, err := registry.Open(d)
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Close()
	fn(r)
}

// activeName adds name for blue and verifies it.
func (f *fixture) activeName(name, blue string) {
	f.t.Helper()
	f.must(0, "open", blue, "8080", "--open", "--name", strings.TrimSuffix(name, "."+testZone))
	f.res.publish(name)
	f.withReg(func(r *registry.Registry) {
		b, err := r.GetBlue(blue)
		if err != nil {
			f.t.Fatal(err)
		}
		f.res.caa[name] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
	})
	f.must(0, "verify", name)
}

// caaMatches reports whether rec is exactly the record a static name must
// carry (SPEC §9): flag 0, tag issue, the authority as issuer, and exactly
// the parameters accounturi=<account> and validationmethods=tls-alpn-01, in
// either order.
func caaMatches(rec CAARecord, authority, account string) bool {
	return caaMatchesMethod(rec, authority, account, "tls-alpn-01")
}

// fullUsage is every command's full forms, as the man page's SYNOPSIS holds
// them.
func fullUsage() string {
	var b strings.Builder
	b.WriteString(globalUsage + "\n")
	for _, c := range commandDocs() {
		for _, f := range c.forms {
			b.WriteString("  " + f + "\n")
		}
	}
	return b.String()
}
