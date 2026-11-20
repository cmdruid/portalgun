package testutil

import (
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

// Proves SPEC §13 ("Proposed for phase P"): the authority's front tells a connection the relay announced from one made directly, and passes the bytes both ways unchanged (D-12).
func TestAuthorityFrontCounts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	f, err := StartAuthorityFront(&Pebble{DirectoryURL: "https://" + ln.Addr().String() + "/dir"})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if want := "https://localhost:" + strconv.Itoa(int(f.Port)) + "/dir"; f.DirectoryURL != want {
		t.Fatalf("DirectoryURL %q, want %q", f.DirectoryURL, want)
	}
	echo := func() {
		t.Helper()
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(f.Port)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
			t.Fatalf("echo %q %v", b, err)
		}
	}
	if f.Admit(netip.MustParseAddr("::1")) || f.Admit(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("admitted an address the front does not listen on")
	}
	echo()
	if !f.Admit(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("did not admit the front's address")
	}
	echo()
	f.Direct(echo)
	Eventually(t, 10*time.Second, "three connections counted", func() bool {
		return f.Counts() == FrontCounts{Relayed: 1, Direct: 1, Unrelayed: 1}
	})
}
