package blue

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Real rows of this machine's tables (loopback addresses only), and the
// header lines as the kernel writes them.
const (
	tcp4Header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode                                                     "
	// 127.0.0.1:631 listening, owned by root.
	tcp4Listen = "   6: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 42326174 1 0000000000000000 100 0 0 10 0                  "
	// 127.0.0.1:18067 to 127.0.0.1:48296, in TIME_WAIT: twelve fields.
	tcp4TimeWait = "  35: 0100007F:4693 0100007F:BCA8 06 00000000:00000000 03:00001210 00000000     0        0 0 3 0000000000000000                                      "
	// 127.0.0.1:631 from 127.0.0.1:59712, taken by root's listener and
	// waiting to be accepted (no inode yet).
	tcp4Taken  = "  12: 0100007F:0277 0100007F:E940 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 20 4 30 10 -1                     "
	tcp6Header = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
	// [::1]:631 listening, owned by root.
	tcp6Listen = "   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 42326173 1 0000000000000000 100 0 0 10 0"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParseSocketTable(t *testing.T) {
	join := func(lines ...string) []byte { return []byte(strings.Join(lines, "\n") + "\n") }
	lis := func(a string, port int, uid uint32) []Socket { return []Socket{listening(a, port, uid)} }
	for _, tc := range []struct {
		what string
		in   []byte
		v6   bool
		want []Socket
		ok   bool
	}{
		// Proves SPEC §6: a real IPv4 row that listens is read with its address, port, state and owner, and the header is skipped.
		{"ipv4 listen", join(tcp4Header, tcp4Listen), false, lis("127.0.0.1", 631, 0), true},
		// Proves SPEC §6 (review of phase B): a row that is not listening is read too, with its remote end and state.
		{"ipv4 time-wait", join(tcp4Header, tcp4TimeWait), false, []Socket{{Addr: addr("127.0.0.1"), Port: 18067, Remote: addr("127.0.0.1"), RemotePort: 48296, State: 6, UID: 0}}, true},
		// Proves SPEC §6 (review of phase B): a real row of a connection taken by a listener, waiting to be accepted, is read with its remote end and its owner.
		{"ipv4 taken", join(tcp4Header, tcp4Taken), false, []Socket{{Addr: addr("127.0.0.1"), Port: 631, Remote: addr("127.0.0.1"), RemotePort: 59712, State: TCPEstablished, UID: 0}}, true},
		// Proves SPEC §6: a real IPv6 row that listens is read with its address, port and owner.
		{"ipv6 listen", join(tcp6Header, tcp6Listen), true, lis("::1", 631, 0), true},
		// Proves SPEC §6: a table with only its header has no sockets.
		{"header only", join(tcp4Header), false, nil, true},
		// Proves SPEC §6: the owner's number is the eighth field, in decimal.
		{"owner", join(tcp4Header, strings.Replace(tcp4Listen, "00000000     0 ", "00000000  1001 ", 1)), false, lis("127.0.0.1", 631, 1001), true},
		// Proves SPEC §6: 0.0.0.0 is read as the wildcard.
		{"wildcard", join(tcp4Header, strings.Replace(tcp4Listen, "0100007F:0277", "00000000:1F90", 1)), false, lis("0.0.0.0", 8080, 0), true},
		// Proves SPEC §6: :: is read as the IPv6 wildcard.
		{"ipv6 wildcard", join(tcp6Header, strings.Replace(tcp6Listen, "00000000000000000000000001000000:0277", "00000000000000000000000000000000:1F90", 1)), true, lis("::", 8080, 0), true},
		// Proves SPEC §6: an IPv4 address mapped into IPv6 is read as such.
		{"mapped", join(tcp6Header, strings.Replace(tcp6Listen, "00000000000000000000000001000000", "0000000000000000FFFF00000100007F", 1)), true, lis("::ffff:127.0.0.1", 631, 0), true},
		// Proves SPEC §6 (review of phase B): a remote address that does not parse makes the whole reading fail.
		{"bad remote", join(tcp4Header, strings.Replace(tcp4Taken, "0100007F:E940", "0100007G:E940", 1)), false, nil, false},
		// Proves SPEC §6 (review of phase B): a remote port of other than four hexadecimal digits makes the whole reading fail.
		{"bad remote port", join(tcp4Header, strings.Replace(tcp4Taken, "0100007F:E940", "0100007F:E94", 1)), false, nil, false},
		// Proves SPEC §6: a table without its header is refused whole.
		{"no header", join(tcp4Listen), false, nil, false},
		// Proves SPEC §6: an empty table is refused.
		{"empty", nil, false, nil, false},
		// Proves SPEC §6: a row that does not parse makes the whole reading fail, so that no listener is passed over.
		{"bad row among good", join(tcp4Header, tcp4Listen, "   7: zz00007F:0277 00000000:0000 0A 0 0 0 0 0"), false, nil, false},
		// Proves SPEC §6: an IPv4 address of the IPv6 table's length is refused.
		{"v6 address in v4 table", join(tcp4Header, tcp6Listen), false, nil, false},
		// Proves SPEC §6: an IPv6 address of the IPv4 table's length is refused.
		{"v4 address in v6 table", join(tcp6Header, tcp4Listen), true, nil, false},
		// Proves SPEC §6: a row with fewer than eight fields is refused.
		{"short row", join(tcp4Header, "   6: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000"), false, nil, false},
		// Proves SPEC §6: an owner's number that is not decimal is refused.
		{"owner hex", join(tcp4Header, strings.Replace(tcp4Listen, "00000000     0 ", "00000000    -1 ", 1)), false, nil, false},
		// Proves SPEC §6: a port of other than four hexadecimal digits is refused.
		{"port length", join(tcp4Header, strings.Replace(tcp4Listen, ":0277", ":277", 1)), false, nil, false},
		// Proves SPEC §6: a state of other than two hexadecimal digits is refused.
		{"state", join(tcp4Header, strings.Replace(tcp4Listen, " 0A ", " A ", 1)), false, nil, false},
		// Proves SPEC §6: a slot without its colon is refused.
		{"slot", join(tcp4Header, strings.Replace(tcp4Listen, "6:", "6", 1)), false, nil, false},
	} {
		got, err := parseSocketTable(tc.in, tc.v6)
		if (err == nil) != tc.ok || (tc.ok && !slices.Equal(got, tc.want)) {
			t.Errorf("%s: got %v, %v", tc.what, got, err)
		}
		if err != nil && err != errSocketTable {
			t.Errorf("%s: error %v", tc.what, err)
		}
	}
}

// Proves SPEC §6 and AGENTS.md rule 2: no table makes the reader panic; an
// error is the one fixed error; every socket read has a port of 16 bits and
// an address of the table's family.
func FuzzParseSocketTable(f *testing.F) {
	f.Add([]byte(tcp4Header+"\n"+tcp4Listen+"\n"+tcp4TimeWait+"\n"), false)
	f.Add([]byte(tcp4Header+"\n"+tcp4Taken+"\n"), false)
	f.Add([]byte(tcp6Header+"\n"+tcp6Listen+"\n"), true)
	f.Add([]byte(tcp6Header+"\n"+tcp4Listen+"\n"), true)
	f.Add([]byte("sl\n0: :0 x 0A x x x 0\n"), false)
	f.Add([]byte(""), false)
	f.Fuzz(func(t *testing.T, b []byte, v6 bool) {
		socks, err := parseSocketTable(b, v6)
		if err != nil {
			if err != errSocketTable || socks != nil {
				t.Fatal("an error with sockets, or another error")
			}
			return
		}
		for _, s := range socks {
			if s.Port < 0 || s.Port > 65535 || s.Addr.Is6() != v6 || !s.Addr.IsValid() ||
				s.RemotePort < 0 || s.RemotePort > 65535 || s.Remote.Is6() != v6 || !s.Remote.IsValid() {
				t.Fatalf("read %+v", s)
			}
		}
	})
}

// Proves SPEC §6: blue reads the kernel's tables with the right byte order:
// sockets this test opens, on ports the system chooses, are found with
// their addresses, ports and owner.
func TestSocketTablesByteOrder(t *testing.T) {
	type opened struct {
		addr netip.Addr
		port int
	}
	var want []opened
	for _, a := range []struct{ network, addr string }{
		{"tcp4", "127.0.0.1:0"}, {"tcp4", "0.0.0.0:0"}, {"tcp6", "[::1]:0"}, {"tcp6", "[::]:0"},
	} {
		ln, err := net.Listen(a.network, a.addr)
		if err != nil {
			if a.network == "tcp6" {
				t.Logf("no IPv6 here: %v", err)
				continue
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		ap := ln.Addr().(*net.TCPAddr).AddrPort()
		want = append(want, opened{addr: ap.Addr(), port: int(ap.Port())})
	}
	socks, err := readSocketTables()
	if err != nil {
		t.Fatalf("the kernel's tables: %v", err)
	}
	uid := uint32(os.Getuid())
	for _, w := range want {
		if !slices.ContainsFunc(socks, func(s Socket) bool {
			return s.Addr == w.addr && s.Port == w.port && s.State == TCPListen && s.UID == uid && s.RemotePort == 0 && s.Remote.IsUnspecified()
		}) {
			t.Errorf("%v port %d (owner %d) not found among %d sockets", w.addr, w.port, uid, len(socks))
		}
	}
}

// floodedTable is a table of the kernel's form holding n rows of short
// connections a bystander opened and closed between two of its own
// addresses (in TIME_WAIT: no descriptor held), then rows, then more, each
// row a line.
func floodedTable(n int, rows ...string) []byte {
	var b strings.Builder
	b.WriteString(tcp4Header + "\n")
	for i := range n {
		fmt.Fprintf(&b, "%6d: 0200007F:%04X 0300007F:%04X 06 00000000:00000000 03:00001210 00000000  1003        0 0 3 0000000000000000                                      \n",
			i, 20000+i%20000, 40000+i/20000)
	}
	for _, r := range rows {
		b.WriteString(r + "\n")
	}
	return []byte(b.String())
}

// Proves SPEC §8 (standing rule 7, review of phase C): a table a bystander has filled with 140,000 short connections is still read, keeping only the rows the check asks about; a row that does not parse, anywhere in it, still fails the reading.
func TestSocketTableFlooded(t *testing.T) {
	dir := t.TempDir()
	v4, v6 := filepath.Join(dir, "tcp"), filepath.Join(dir, "tcp6")
	table := floodedTable(140000, tcp4Listen, tcp4Taken)
	if err := os.WriteFile(v4, table, 0o600); err != nil {
		t.Fatal(err)
	}
	near := netip.MustParseAddrPort("127.0.0.1:59712")
	q := &tableQuery{ports: map[int]bool{631: true}, near: map[netip.AddrPort]bool{near: true}}
	start := time.Now()
	socks, err := readTablesAt(context.Background(), v4, v6, q)
	t.Logf("a table of %d bytes read in %v", len(table), time.Since(start))
	if err != nil {
		t.Fatalf("the flooded table: %v", err)
	}
	if len(socks) != 1 || portRule(socks, 631, near, 1003) != portUnaccepted {
		t.Fatalf("kept %d rows: %v", len(socks), socks)
	}
	bad := floodedTable(140000, tcp4Listen, tcp4Taken, "  99: not a row")
	if err := os.WriteFile(v4, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if socks, err := readTablesAt(context.Background(), v4, v6, q); err != errSocketTable || socks != nil {
		t.Fatalf("a row that does not parse: %v, %v", socks, err)
	}
}

func TestScanSocketTableBounds(t *testing.T) {
	table := floodedTable(10, tcp4Listen)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	long := tcp4Listen + strings.Repeat(" 0", maxRowBytes)
	for _, tc := range []struct {
		what  string
		ctx   context.Context
		in    []byte
		limit int64
		ok    bool
	}{
		// Proves SPEC §8 (review of phase C): a table within the bound is read.
		{"at the bound", context.Background(), table, int64(len(table)), true},
		// Proves SPEC §8 (standing rule 7): a table past the bound is refused, not read in part.
		{"past the bound", context.Background(), table, int64(len(table)) - 1, false},
		// Proves SPEC §8 (standing rule 7): a row longer than maxRowBytes is refused.
		{"row too long", context.Background(), []byte(tcp4Header + "\n" + long + "\n"), maxTableBytes, false},
		// Proves SPEC §8 (standing rule 7): a reading whose context has ended is refused.
		{"context ended", ended, floodedTable(2*rowsPerLook, tcp4Listen), maxTableBytes, false},
	} {
		socks, err := scanSocketTable(tc.ctx, bytes.NewReader(tc.in), false, tc.limit, nil)
		if (err == nil) != tc.ok || (err != nil && (err != errSocketTable || socks != nil)) {
			t.Errorf("%s: %d rows, %v", tc.what, len(socks), err)
		}
	}
}

func TestPortRule(t *testing.T) {
	const me, other = 1001, 1002
	near := netip.MustParseAddrPort("127.0.0.1:50000")
	// taken is the other end of blue's connection, owned by uid.
	taken := func(uid uint32) Socket {
		return Socket{Addr: addr("127.0.0.1"), Port: 8080, Remote: addr("127.0.0.1"), RemotePort: 50000, State: TCPEstablished, UID: uid}
	}
	// lingering is a row of an older connection between the same two ends,
	// in TIME_WAIT, as the kernel writes it (owner 0).
	lingering := func(uid uint32) Socket {
		s := taken(uid)
		s.State = TCPTimeWait
		return s
	}
	// blueEnd is blue's own end of it.
	blueEnd := Socket{Addr: addr("127.0.0.1"), Port: 50000, Remote: addr("127.0.0.1"), RemotePort: 8080, State: TCPEstablished, UID: selfUID}
	l := func(a string, uid uint32) Socket { return listening(a, 8080, uid) }
	for _, tc := range []struct {
		what  string
		socks []Socket
		asker uint32
		want  portAnswer
	}{
		// Proves SPEC §6: the asker passes the check of the port when the socket that takes blue's own connection to 127.0.0.1 on that port is the asker's.
		{"taken by the asker", []Socket{l("127.0.0.1", me), taken(me), blueEnd}, me, portYours},
		// Proves SPEC §6 (review of phase B): the asker's socket took the connection while the listener does not appear in the reading: the connection decides.
		{"taken, listener passed over", []Socket{taken(me), blueEnd}, me, portYours},
		// Proves SPEC §6 (review of phase B): another account's socket took the connection: refused, whatever the asker listens on.
		{"taken by another", []Socket{l("127.0.0.1", other), l("::", me), taken(other), blueEnd}, me, portNotYours},
		// Proves SPEC §6 (review of phase B): another account's socket took the connection and its listener was passed over: still refused.
		{"taken by another, its listener passed over", []Socket{l("::", me), taken(other), blueEnd}, me, portNotYours},
		// Proves SPEC §6 (review of phase B): the other end of the connection not among the rows read is neither answer: the tables are read again.
		{"not found", []Socket{l("127.0.0.1", me), l("::", me), blueEnd}, me, portUnseen},
		// Proves SPEC §6: the asker passes the check of the port when the socket that takes blue's own connection to 127.0.0.1 on that port is the asker's, whatever another account listens on, on another address.
		{"another listens on ::1", []Socket{l("127.0.0.1", me), l("::1", other), taken(me), blueEnd}, me, portYours},
		// Proves SPEC §6: the asker passes the check of the port when the socket that takes blue's own connection to 127.0.0.1 on that port is the asker's, though another account listens on 127.0.0.2 or a LAN address.
		{"another listens on 127.0.0.2 and a LAN address", []Socket{l("127.0.0.1", me), l("127.0.0.2", other), l("192.168.1.5", other), taken(me), blueEnd}, me, portYours},
		// Proves SPEC §6: the asker passes the check of the port when the socket that takes blue's own connection to 127.0.0.1 on that port is the asker's, though another account's listener on 0.0.0.0 is not the one that took it.
		{"another listens on 0.0.0.0", []Socket{l("127.0.0.1", me), l("0.0.0.0", other), taken(me), blueEnd}, me, portYours},
		// Proves SPEC §6: the socket that takes blue's own connection decides, whoever else listens: another account's socket took it, the asker's listener on another address does not help.
		{"taken by another, asker on 127.0.0.2", []Socket{l("127.0.0.2", me), l("0.0.0.0", other), taken(other), blueEnd}, me, portNotYours},
		// Proves SPEC §6 (review of phase B): a row with the right ports but another remote address is not the connection's other end.
		{"another remote address", []Socket{l("127.0.0.1", me), {Addr: addr("127.0.0.1"), Port: 8080, Remote: addr("127.0.0.2"), RemotePort: 50000, State: TCPEstablished, UID: me}, blueEnd}, me, portUnseen},
		// Proves SPEC §6 (review of phase B): a row with the right addresses but another remote port is not the connection's other end.
		{"another remote port", []Socket{l("127.0.0.1", me), {Addr: addr("127.0.0.1"), Port: 8080, Remote: addr("127.0.0.1"), RemotePort: 50001, State: TCPEstablished, UID: me}}, me, portUnseen},
		// Proves SPEC §6 (review of phase B): a row on another local address is not the connection's other end.
		{"another local address", []Socket{{Addr: addr("127.0.0.2"), Port: 8080, Remote: addr("127.0.0.1"), RemotePort: 50000, State: TCPEstablished, UID: me}}, me, portUnseen},
		// Proves SPEC §6 (review of phase B): a listening row is never the connection's other end.
		{"a listening row", []Socket{{Addr: addr("127.0.0.1"), Port: 8080, Remote: addr("127.0.0.1"), RemotePort: 50000, State: TCPListen, UID: me}}, me, portUnseen},
		// Proves SPEC §6 (review of phase B): a connection taken by a dual-stack socket on ::, as the kernel writes it in IPv6 with mapped addresses, is the asker's.
		{"mapped", []Socket{l("::", me), {Addr: addr("::ffff:127.0.0.1"), Port: 8080, Remote: addr("::ffff:127.0.0.1"), RemotePort: 50000, State: TCPEstablished, UID: me}}, me, portYours},
		// Proves SPEC §6 (review of phase B): two rows for the other end, one of another account, refuse.
		{"two rows, one another's", []Socket{taken(me), taken(other)}, me, portNotYours},
		// Proves SPEC §6: the other end of blue's connection with no owner yet (the kernel writes 0 while it waits to be accepted, as for root's) is not known: neither yours nor another's.
		{"no owner yet", []Socket{l("127.0.0.1", me), taken(0), blueEnd}, me, portUnaccepted},
		// Proves SPEC §6: a row with no owner yet and another account's row for the other end refuse at once.
		{"no owner and another's", []Socket{taken(0), taken(other)}, me, portNotYours},
		// Proves SPEC §6: another account's row and a row with no owner yet refuse at once, in the other order too.
		{"another's and no owner", []Socket{taken(other), taken(0)}, me, portNotYours},
		// Proves SPEC §6: a row of the asker's beside one with no owner yet is not yet known: the tables are read again.
		{"the asker's and no owner", []Socket{taken(me), taken(0)}, me, portUnaccepted},
		// Proves SPEC §6: 0 is never taken for the asker: root never asks, and a row with no owner is not surely root's.
		{"asker 0", []Socket{taken(0)}, 0, portUnaccepted},
		// Proves SPEC §6: a lingering TIME_WAIT row of an older connection between the same two ends is not read: beside the asker's row, the asker's.
		{"lingering TIME_WAIT, the asker's", []Socket{lingering(0), taken(me), blueEnd}, me, portYours},
		// Proves SPEC §6: a lingering TIME_WAIT row alone is not the connection's other end: unseen, never passed.
		{"lingering TIME_WAIT alone", []Socket{l("127.0.0.1", me), lingering(0)}, me, portUnseen},
		// Proves SPEC §6: a lingering TIME_WAIT row beside another account's row does not help: refused.
		{"lingering TIME_WAIT, another's", []Socket{lingering(0), taken(other)}, me, portNotYours},
		// Proves SPEC §6: a lingering TIME_WAIT row beside a row with no owner yet: not known.
		{"lingering TIME_WAIT, no owner", []Socket{lingering(0), taken(0)}, me, portUnaccepted},
		// Proves SPEC §6: listeners on other ports do not count, either way.
		{"other ports", []Socket{l("127.0.0.1", me), taken(me), listening("0.0.0.0", 8081, other)}, me, portYours},
		// Proves SPEC §6: nothing read at all is not found.
		{"nothing", nil, me, portUnseen},
	} {
		if got := portRule(tc.socks, 8080, near, tc.asker); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, got, tc.want)
		}
	}
}

func TestAccountNamed(t *testing.T) {
	for _, tc := range []struct {
		what   string
		passwd string
		uid    uint32
		want   string
	}{
		// Proves SPEC §6: a number carried by exactly one entry is that entry's name.
		{"one entry", passwdSample, 1001, "svc"},
		// Proves SPEC §6: a number with no entry has no name.
		{"no entry", passwdSample, 1500, ""},
		// Proves SPEC §6: a number carried by two entries has no name.
		{"two entries", passwdSample + "twin:x:1001:1001::/:/bin/sh\n", 1001, ""},
		// Proves SPEC §6: an entry whose name appears twice has no name.
		{"name twice", passwdSample + "svc:x:1009:1009::/:/bin/sh\n", 1001, ""},
		// Proves SPEC §6: a malformed line carrying the number does not count.
		{"malformed line", passwdSample + "bad:x:+1001\n", 1001, "svc"},
		// Proves SPEC §6: an empty file names nobody.
		{"empty", "", 1001, ""},
	} {
		got, ok := accountNamed([]byte(tc.passwd), tc.uid)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q, %v", tc.what, got, ok)
		}
	}
}

func TestRequestable(t *testing.T) {
	tun := mustName(t, testTunnel)
	svc := grant.Account{Name: "svc", UID: ownerUID}
	other := grant.Account{Name: "other", UID: otherUID}
	g := &grant.Grant{Wildcard: "w", WildcardAccount: &svc, Entries: []grant.Entry{static(linkHost, grant.ModeLink, 8080), fixedEntry("f.w.example.test", 8080),
		{Kind: grant.KindRandom, Names: []string{"aaaaaaaaaaaaaaa2.w.example.test"}, FirstPort: 9000, LastPort: 9009}}}
	for _, tc := range []struct {
		what  string
		name  string
		g     *grant.Grant
		asker grant.Account
		want  bool
	}{
		// Proves SPEC §8: the wildcard's account may ask for a fixed name under its portal's wildcard.
		{"under wildcard", "new.w.example.test", g, svc, true},
		// Proves SPEC §8: only the wildcard's account may ask for a fixed name under it.
		{"under wildcard, another account", "new.w.example.test", g, other, false},
		// Proves SPEC §8: the wildcard's account is matched by name as well as number.
		{"under wildcard, number alone", "new.w.example.test", g, grant.Account{Name: "svc2", UID: ownerUID}, false},
		// Proves SPEC §8: a fixed name the grant holds may not be asked for again.
		{"fixed held", "f.w.example.test", g, svc, false},
		// Proves SPEC §8: a random name of the grant may not be asked for as a fixed name.
		{"random held", "aaaaaaaaaaaaaaa2.w.example.test", g, svc, false},
		// Proves SPEC §5: a name deeper than one label under the wildcard may not.
		{"deeper under wildcard", "x.new.w.example.test", g, svc, false},
		// Proves SPEC §5: a name under another label than the wildcard's may not.
		{"under another label", "new.v.example.test", g, svc, false},
		// Proves SPEC §5: the reserved label may not be asked for under the wildcard either.
		{"reserved under wildcard", "tunnel.w.example.test", g, svc, false},
		// Proves SPEC §8: with no grant there is no wildcard to ask under.
		{"under wildcard, no grant", "new.w.example.test", nil, svc, false},
		// Proves SPEC §6: a name directly under the zone stays as it is for the wildcard's account.
		{"wildcard's account, under the zone", "a.example.test", g, svc, true},
		// Proves SPEC §6: one label directly under the zone may be asked for.
		{"one label", "a.example.test", g, other, true},
		// Proves SPEC §6: with no grant, one label under the zone may be asked for.
		{"no grant", "a.example.test", nil, other, true},
		// Proves SPEC §6: a name under another zone may not.
		{"other zone", "a.other.test", g, other, false},
		// Proves SPEC §6: a deeper name may not.
		{"two labels", "x.a.example.test", g, other, false},
		// Proves SPEC §6: the zone itself may not.
		{"the zone", "example.test", g, other, false},
		// Proves SPEC §6: the reserved label may not.
		{"reserved", "tunnel.example.test", g, other, false},
		// Proves SPEC §6: a name the grant serves may not.
		{"served", linkHost, g, other, false},
		// Proves SPEC §6: the grant's wildcard label may not.
		{"wildcard label", "w.example.test", g, other, false},
	} {
		if got := requestable(mustName(t, tc.name), tun, tc.g, tc.asker); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.what, got, tc.want)
		}
	}
}

// The accounts of the request tests: svc (1001) and other (1002) as in
// passwdSample; 1600 carried by two entries; twin, a name on two entries;
// Bad, a name outside the pattern; and 13 more accounts u1 to u13 for the
// limit of the portal.
const (
	twoEntries = 1600
	twinUID    = 1700
	badUID     = 1800
	nobodyUID  = 65534
)

func requestPasswd() string {
	s := passwdSample + "nobody:x:65534:65534::/:/bin/false\n" +
		"one:x:1600:1600::/:/bin/sh\ntwo:x:1600:1600::/:/bin/sh\n" +
		"twin:x:1700:1700::/:/bin/sh\ntwin:x:1701:1701::/:/bin/sh\n" +
		"Bad:x:1800:1800::/:/bin/sh\n" +
		"blue:x:900:900::/:/bin/sh\n"
	for i := 1; i <= 13; i++ {
		s += "u" + itoa(i) + ":x:" + itoa(2000+i) + ":1::/:/bin/sh\n"
	}
	return s
}

func itoa(i int) string { return strconv.Itoa(i) }

// requestWorld is a blue portal with the request tests' accounts, whose
// listening sockets the test sets, serving app.example.test. The test
// plays the kernel: a connection blue makes to 127.0.0.1 on a port is
// taken by the listener there (on 127.0.0.1, else 0.0.0.0, else ::), and
// the tables then hold its other end under that listener's owner.
type requestWorld struct {
	*fixture
	socks atomic.Pointer[[]Socket] // the listening sockets
	fail  atomic.Bool              // the socket tables cannot be read
	sink  *alarmSink

	mu    sync.Mutex
	conns map[int]Socket // blue's open connections by its own port: their other ends
	next  int            // blue's next own port
	dials int            // connections blue has made
}

// taker returns the listener of socks that takes a connection to
// 127.0.0.1:port, as the kernel chooses it.
func taker(socks []Socket, port int) (Socket, bool) {
	for _, want := range []netip.Addr{addr("127.0.0.1"), addr("0.0.0.0"), addr("::")} {
		for _, s := range socks {
			if s.State == TCPListen && s.Port == port && s.Addr == want {
				return s, true
			}
		}
	}
	return Socket{}, false
}

// playedConn is blue's end of a connection the test plays: LocalAddr is
// blue's own end, and Close takes the other end out of the tables.
type playedConn struct {
	net.Conn
	local *net.TCPAddr
	done  func()
}

func (c *playedConn) LocalAddr() net.Addr { return c.local }
func (c *playedConn) Close() error {
	c.done()
	return c.Conn.Close()
}

func (w *requestWorld) dial(_ context.Context, port int) (net.Conn, error) {
	l, ok := taker(*w.socks.Load(), port)
	if !ok {
		return nil, syscall.ECONNREFUSED
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dials++
	w.next++
	near := 40000 + w.next%20000
	w.conns[near] = Socket{Addr: addr("127.0.0.1"), Port: port, Remote: addr("127.0.0.1"), RemotePort: near, State: TCPEstablished, UID: l.UID}
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() {
		w.mu.Lock()
		delete(w.conns, near)
		w.mu.Unlock()
	}}, nil
}

func (w *requestWorld) sockets() ([]Socket, error) {
	if w.fail.Load() {
		return nil, errSocketTable
	}
	out := append([]Socket{}, *w.socks.Load()...)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.conns {
		out = append(out, s)
	}
	return out, nil
}

// open is how many connections blue holds open.
func (w *requestWorld) open() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.conns)
}

func requestConfig(w *requestWorld) func(*Config) {
	w.conns = map[int]Socket{}
	return func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(requestPasswd()), nil }
		c.Sockets = w.sockets
		c.DialPort = w.dial
		withAlarm(w.sink)(c)
		c.ReportSoon = 10 * time.Millisecond
		c.LinksEvery = 10 * time.Millisecond
	}
}

func startRequests(t *testing.T, more func(*fixtureOpts)) *requestWorld {
	t.Helper()
	w := &requestWorld{sink: newSink(false)}
	w.socks.Store(&[]Socket{})
	o := fixtureOpts{config: requestConfig(w)}
	if more != nil {
		more(&o)
	}
	w.fixture = startFixture(t, o)
	w.sendGrant(static(linkHost, grant.ModeLink, 8080))
	w.waitServing(linkHost)
	return w
}

// listen makes uid the only account listening on port, on 127.0.0.1,
// beside whatever else listens on other ports.
func (w *requestWorld) listen(port int, uid uint32) {
	var out []Socket
	for _, s := range *w.socks.Load() {
		if s.Port != port {
			out = append(out, s)
		}
	}
	out = append(out, listening("127.0.0.1", port, uid))
	w.socks.Store(&out)
}

// listening is a row of a socket listening on a:port, owned by uid.
func listening(a string, port int, uid uint32) Socket {
	ad := addr(a)
	none := netip.IPv4Unspecified()
	if ad.Is6() {
		none = netip.IPv6Unspecified()
	}
	return Socket{Addr: ad, Port: port, Remote: none, State: TCPListen, UID: uid}
}

func (w *requestWorld) pending() []grant.Request { return w.blue.impl.requestList() }

// lastHas waits until the last report red has received holds exactly the
// requests named, in any order.
func (w *requestWorld) lastHas(what string, want ...string) {
	w.t.Helper()
	testutil.Eventually(w.t, within, what, func() bool {
		rs := w.reports()
		if len(rs) == 0 {
			return false
		}
		var got []string
		for _, q := range rs[len(rs)-1].Requests {
			got = append(got, q.Name)
		}
		slices.Sort(got)
		slices.Sort(want)
		return slices.Equal(got, want)
	})
}

func TestRegisterRefusals(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	w.listen(9000, nobodyUID)
	w.listen(9001, twoEntries)
	w.listen(9002, twinUID)
	w.listen(9003, badUID)
	w.listen(9004, 0)
	w.listen(9005, selfUID)
	w.listen(9006, 1500)
	w.listen(80, ownerUID)
	w.listen(1023, ownerUID)
	both := append(append([]Socket{}, *w.socks.Load()...),
		listening("127.0.0.1", 9100, ownerUID), listening("0.0.0.0", 9100, otherUID),
		listening("::", 9101, otherUID),
		// 9102: the asker's socket takes the connection; another account listens on other addresses.
		listening("127.0.0.1", 9102, ownerUID), listening("127.0.0.2", 9102, otherUID), listening("::1", 9102, otherUID))
	w.socks.Store(&both)
	for _, tc := range []struct {
		what   string
		caller uint32
		name   string
		port   int
		mode   grant.Mode
		want   error
	}{
		// Proves SPEC §6: root cannot ask for a name: it cannot be a name's account.
		{"root", 0, "a.example.test", 9004, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: blue's own account cannot ask for a name.
		{"self", selfUID, "a.example.test", 9005, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: the nobody account cannot ask for a name.
		{"nobody", nobodyUID, "a.example.test", 9000, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6 (Proposed item 3): a caller whose number has no entry in the account file cannot ask.
		{"no entry", 1500, "a.example.test", 9006, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a caller whose number has two entries in the account file cannot ask.
		{"two entries", twoEntries, "a.example.test", 9001, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a caller whose entry's name appears twice cannot ask.
		{"name twice", twinUID, "a.example.test", 9002, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a caller whose name is outside the pattern of an account's name cannot ask.
		{"bad name", badUID, "a.example.test", 9003, grant.ModeLink, ErrRequestNotAllowed},
		// Proves SPEC §6: a mode other than open or link is refused.
		{"mode", ownerUID, "a.example.test", 8080, "static", ErrRequestMode},
		// Proves SPEC §6: a name under another zone is refused.
		{"other zone", ownerUID, "a.other.test", 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: a name two labels under the zone is refused.
		{"deeper", ownerUID, "x.a.example.test", 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: the reserved label is refused.
		{"reserved", ownerUID, "tunnel.example.test", 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: a name the grant already serves is refused.
		{"served", ownerUID, linkHost, 8080, grant.ModeLink, ErrRequestName},
		// Proves SPEC §6: a privileged port is refused.
		{"port 80", ownerUID, "a.example.test", 80, grant.ModeLink, ErrRequestPort},
		// Proves SPEC §6: port 1023 is privileged and refused.
		{"port 1023", ownerUID, "a.example.test", 1023, grant.ModeLink, ErrRequestPort},
		// Proves SPEC §6: a port nobody listens on is refused.
		{"nobody listens", ownerUID, "a.example.test", 8081, grant.ModeLink, ErrPortNotYours},
		// Proves SPEC §6: a port another account listens on is refused.
		{"another's port", otherUID, "a.example.test", 8080, grant.ModeLink, ErrPortNotYours},
		// Proves SPEC §6 (review of phase B): a port where only another account's socket takes the connection to 127.0.0.1 is refused, whoever else listens.
		{"taken by another", ownerUID, "a.example.test", 9101, grant.ModeLink, ErrPortNotYours},
	} {
		id, err := w.blue.Register(tc.caller, mustName(t, tc.name), tc.port, tc.mode)
		if err != tc.want || id != "" {
			t.Errorf("%s: %q, %v; want %v", tc.what, id, err, tc.want)
		}
	}
	// Proves SPEC §6: the asker passes the check of the port when the socket that takes blue's own connection to 127.0.0.1 on that port is the asker's: a bystander listening on another address of the port (127.0.0.2, ::1, or 0.0.0.0 beside the asker's 127.0.0.1) does not refuse the request.
	for _, port := range []int{9100, 9102} {
		if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), port, grant.ModeLink); err != nil {
			t.Fatalf("port %d with a bystander on another address: %v", port, err)
		}
		if err := w.blue.CancelRequest(ownerUID, mustName(t, "a.example.test")); err != nil {
			t.Fatal(err)
		}
	}
	// Proves SPEC §6: when the machine's sockets cannot be read, a request is refused and the log says why.
	w.fail.Store(true)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrPortNotYours {
		t.Fatalf("sockets unread: %v", err)
	}
	if w.log.count("the machine's listening sockets cannot be read; requests are refused") != 1 {
		t.Fatal("the log does not say why")
	}
	w.fail.Store(false)
	if len(w.pending()) != 0 {
		t.Fatalf("a refused request was kept: %v", w.pending())
	}
	// Proves SPEC §6 (review of phase B): blue closes every connection it made to judge a port.
	if n := w.open(); n != 0 {
		t.Fatalf("%d connections left open", n)
	}
	// Proves AGENTS.md rule 2: nothing the log holds of a refusal is beyond the parsed name, the port and the number.
	for _, l := range w.log.all() {
		if strings.Contains(l, "static") {
			t.Fatalf("the log repeats the mode sent: %q", l)
		}
	}
}

// Proves SPEC §6: a request by the account listening on the port is made,
// with the asker's name from the account file and number from the kernel,
// and the report that follows at once carries it; a second request for the
// same name is refused, whoever asks.
func TestRegisterMade(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	w.listen(8081, otherUID)
	before := w.blue.impl.timeNow().Unix()
	id, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Fatalf("%q, %v", id, err)
	}
	q := w.waitReport("the request in a report", func(r *grant.Report) bool { return len(r.Requests) == 1 }).Requests[0]
	want := grant.Request{ID: id, Name: "a.example.test", Port: 8080, Mode: grant.ModeLink, Account: grant.Account{Name: "svc", UID: ownerUID}, Made: q.Made}
	if q != want || q.Made < before {
		t.Fatalf("reported %+v; want %+v", q, want)
	}
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeOpen); err != ErrNameAskedFor {
		t.Fatalf("the same name again: %v", err)
	}
	if _, err := w.blue.Register(otherUID, mustName(t, "a.example.test"), 8081, grant.ModeOpen); err != ErrNameAskedFor {
		t.Fatalf("the same name by another: %v", err)
	}
	// Proves SPEC §6: an open request is made as a link one is.
	if _, err := w.blue.Register(otherUID, mustName(t, "b2.example.test"), 8081, grant.ModeOpen); err != nil {
		t.Fatal(err)
	}
	if n := len(w.pending()); n != 2 {
		t.Fatalf("%d pending", n)
	}
}

// Proves SPEC §6: the fifth request of an account is refused, and the
// seventeenth of the portal.
func TestRegisterLimits(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	for i := 1; i <= 4; i++ {
		if _, err := w.blue.Register(ownerUID, mustName(t, "s"+itoa(i)+".example.test"), 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.blue.Register(ownerUID, mustName(t, "s5.example.test"), 8080, grant.ModeLink); err != ErrTooManyRequests {
		t.Fatalf("the fifth: %v", err)
	}
	// Twelve more from three accounts make sixteen.
	for a := 1; a <= 3; a++ {
		uid := uint32(2000 + a)
		w.listen(3000+a, uid)
		for i := 1; i <= 4; i++ {
			if _, err := w.blue.Register(uid, mustName(t, "u"+itoa(a)+"n"+itoa(i)+".example.test"), 3000+a, grant.ModeOpen); err != nil {
				t.Fatal(err)
			}
		}
	}
	w.listen(3004, 2004)
	if _, err := w.blue.Register(2004, mustName(t, "late.example.test"), 3004, grant.ModeOpen); err != ErrTooManyRequests {
		t.Fatalf("the seventeenth: %v", err)
	}
	if n := len(w.pending()); n != 16 {
		t.Fatalf("%d pending", n)
	}
	w.waitReport("sixteen requests in a report", func(r *grant.Report) bool { return len(r.Requests) == 16 })
}

// Proves SPEC §6: a request lapses at exactly seven days by blue's time,
// and the report that follows no longer holds it.
func TestRequestLapses(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	made := w.pending()[0].Made
	w.waitReport("the request in a report", func(r *grant.Report) bool { return len(r.Requests) == 1 })
	// The clock to one second before seven days after the request was made.
	w.clock.SetWall(time.Unix(made, 0).Add(7*24*time.Hour - time.Second))
	w.blue.impl.requestsPass()
	if len(w.pending()) != 1 {
		t.Fatal("the request lapsed before seven days")
	}
	w.clock.Advance(time.Second)
	testutil.Eventually(t, within, "the request to lapse", func() bool { return len(w.pending()) == 0 })
	w.lastHas("a report without the request")
	if w.log.count("request lapsed") != 1 {
		t.Fatal("the lapse was not logged")
	}
}

// Proves SPEC §6 ("Asking for a name, on the private machine": a request
// lapses seven days after it was made, by blue's time) and "Before phase B
// is built", item 6: with the wall clock set back below blue's time floor
// the request gains no life; it lapses seven days after it was made, by
// the floor.
func TestRequestLapseWithClockSetBack(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	made := w.pending()[0].Made
	w.clock.SetWall(time.Unix(made, 0).Add(-30 * 24 * time.Hour))
	if now := w.blue.impl.timeNow().Unix(); now < made {
		t.Fatalf("blue's time %d went back below the request's %d", now, made)
	}
	w.clock.Advance(7*24*time.Hour - time.Second)
	w.blue.impl.requestsPass()
	if len(w.pending()) != 1 {
		t.Fatal("the request lapsed before seven days")
	}
	w.clock.Advance(time.Second)
	testutil.Eventually(t, within, "the request to lapse though the clock was set back", func() bool { return len(w.pending()) == 0 })
}

// Proves SPEC §6 ("Asking for a name, on the private machine": when a
// grant is accepted, blue drops the request for every name the grant
// holds), as `requestable` refuses them: a pending request for the label
// that a grant then takes as its wildcard is dropped, though blue serves
// no name of that spelling.
func TestGrantDropsRequestForWildcardLabel(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	for _, n := range []string{"w.example.test", "keep.example.test"} {
		if _, err := w.blue.Register(ownerUID, mustName(t, n), 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	w.sendAccepted(t, []grant.Entry{static(linkHost, grant.ModeLink, 8080), fixedEntry("f.w.example.test", 8080)},
		func(g *grant.Grant) { g.Wildcard = "w" })
	if l := w.pending(); len(l) != 1 || l[0].Name != "keep.example.test" {
		t.Fatalf("after the grant: %v", l)
	}
	if _, err := w.blue.Register(ownerUID, mustName(t, "w.example.test"), 8080, grant.ModeLink); err != ErrRequestName {
		t.Fatalf("the wildcard label asked for again: %v", err)
	}
}

// Proves SPEC §6: the asker can withdraw its request; a bystander cannot,
// and is told there is no such request; root can withdraw anyone's, and
// blue's own account too. The report follows.
func TestCancelRequest(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	a, b, c := mustName(t, "a.example.test"), mustName(t, "b2.example.test"), mustName(t, "c.example.test")
	for _, n := range []names.Name{a, b, c} {
		if _, err := w.blue.Register(ownerUID, n, 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.blue.CancelRequest(otherUID, a); err != ErrNoSuchRequest {
		t.Fatalf("a bystander's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(ownerUID, mustName(t, "none.example.test")); err != ErrNoSuchRequest {
		t.Fatalf("a withdrawal of nothing: %v", err)
	}
	if len(w.pending()) != 3 {
		t.Fatal("a refused withdrawal withdrew")
	}
	if err := w.blue.CancelRequest(ownerUID, a); err != nil {
		t.Fatalf("the asker's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(0, b); err != nil {
		t.Fatalf("root's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(selfUID, c); err != nil {
		t.Fatalf("blue's own account's withdrawal: %v", err)
	}
	if err := w.blue.CancelRequest(ownerUID, a); err != ErrNoSuchRequest {
		t.Fatalf("a second withdrawal: %v", err)
	}
	w.lastHas("a report without the withdrawn requests")
	if len(w.pending()) != 0 {
		t.Fatal("requests left")
	}
}

// failingRequests makes every write of the requests file fail while failing
// is set.
func failingRequests(failing *atomic.Bool) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == requestsFile && failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9): a request that
// cannot be saved is not made, and a withdrawal that cannot be saved is
// refused and leaves the request.
func TestRequestNotSaved(t *testing.T) {
	var failing atomic.Bool
	w := startRequests(t, failingRequests(&failing))
	w.listen(8080, ownerUID)
	failing.Store(true)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrRequestNotSaved {
		t.Fatalf("an unsaved request: %v", err)
	}
	if len(w.pending()) != 0 {
		t.Fatal("an unsaved request was made")
	}
	failing.Store(false)
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != nil {
		t.Fatal(err)
	}
	failing.Store(true)
	if err := w.blue.CancelRequest(ownerUID, mustName(t, "a.example.test")); err != ErrRequestNotSaved {
		t.Fatalf("an unsaved withdrawal: %v", err)
	}
	if len(w.pending()) != 1 {
		t.Fatal("an unsaved withdrawal withdrew")
	}
}

// Proves SPEC §6: pending requests outlive a restart of blue, and are
// reported after it.
func TestRequestsAcrossRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := &requestWorld{sink: newSink(false)}
	w.socks.Store(&[]Socket{listening("0.0.0.0", 8080, ownerUID)})
	cfg := func(o *fixtureOpts) { o.config = requestConfig(w) }
	f := s.start(c, cfg)
	id, err := f.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeOpen)
	if err != nil {
		t.Fatal(err)
	}
	f.stop()
	g := s.start(c, cfg)
	if l := g.blue.impl.requestList(); len(l) != 1 || l[0].ID != id {
		t.Fatalf("after the restart: %v", l)
	}
	g.waitReport("the request reported after the restart", func(r *grant.Report) bool { return len(r.Requests) == 1 && r.Requests[0].ID == id })
}

// Proves SPEC §6: a requests file that cannot be read at start is logged,
// the alarm is raised as "requests unread", and blue starts with none.
func TestRequestsUnread(t *testing.T) {
	dir := newState(t)
	if err := os.WriteFile(filepath.Join(dir.Path(), requestsFile), []byte("not a requests file"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := startRequests(t, func(o *fixtureOpts) { o.state = dir })
	if len(w.pending()) != 0 {
		t.Fatal("requests from a file that does not decode")
	}
	if raised(w.log, alarmRequests, requestsUnread) != 1 {
		t.Fatalf("the alarm: %q", w.log.all())
	}
	testutil.Eventually(t, within, "the alarm delivered", func() bool { return w.sink.count("portal-blue alarm: requests unread") == 1 })
	if w.log.count("the requests file is not valid; starting with no requests") != 1 {
		t.Fatal("not logged")
	}
}

// Proves SPEC §6 (Arriving): a grant that holds the name, whoever's account
// its entry names, drops the request; the report that follows no longer
// holds it, and a request for another name stays.
func TestGrantDropsRequest(t *testing.T) {
	w := startRequests(t, nil)
	w.listen(8080, ownerUID)
	for _, n := range []string{"a.example.test", "keep.example.test"} {
		if _, err := w.blue.Register(ownerUID, mustName(t, n), 8080, grant.ModeLink); err != nil {
			t.Fatal(err)
		}
	}
	w.waitReport("two requests reported", func(r *grant.Report) bool { return len(r.Requests) == 2 })
	e := static("a.example.test", grant.ModeLink, 8080)
	e.Account = &grant.Account{Name: "other", UID: otherUID}
	w.sendAccepted(t, []grant.Entry{static(linkHost, grant.ModeLink, 8080), e}, nil)
	// The grant is visible in the status a step before the request is
	// dropped (accept: remember, then dropGranted), so the drop, which is
	// logged once it is done, is waited for.
	testutil.Eventually(t, within, "the request dropped", func() bool { return w.log.count("request dropped: the grant holds the name") >= 1 })
	if l := w.pending(); len(l) != 1 || l[0].Name != "keep.example.test" {
		t.Fatalf("after the grant: %v", l)
	}
	w.lastHas("a report without the arrived request", "keep.example.test")
	if w.log.count("request dropped: the grant holds the name") != 1 {
		t.Fatal("the arrival was not logged")
	}
	// And the name, now served, cannot be asked for again.
	if _, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrRequestName {
		t.Fatalf("a served name asked for: %v", err)
	}
}
