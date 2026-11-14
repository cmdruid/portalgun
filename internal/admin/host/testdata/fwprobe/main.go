// Command fwprobe is a manual tool, not part of any check: it measures the
// host's firewall.nft against forged UDP to port 53, inside a user and
// network namespace of its own, on loopback only:
//
//	go build -o /tmp/fwprobe ./internal/admin/host/testdata/fwprobe
//	unshare -Urn sh -c 'ip link set lo up && nft -f internal/admin/host/firewall.nft &&
//		nft add rule inet portalgun raw_out udp dport 53 notrack && /tmp/fwprobe 70000'
//
// It sends forged UDP to 127.0.0.1:53 from many 127/8 sources with a raw
// socket, answers each as red would, and reports how many reached the
// answering socket, the kernel's count of tracked connections, and whether
// fresh TCP connections to 443 still succeed. The added rule is the probe's
// own: its forged packets leave through the output hook, where connection
// tracking would take them before the input path's notrack is reached, as
// it never does for a packet from the network.
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func pkt(src [4]byte, sport uint16) []byte {
	b := make([]byte, 20+8+30)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8], b[9] = 64, 17
	copy(b[12:16], src[:])
	copy(b[16:20], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(b[10:], csum(b[:20]))
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], 53)
	binary.BigEndian.PutUint16(b[24:], uint16(len(b)-20))
	return b
}

func main() {
	fill, _ := strconv.Atoi(os.Args[1])
	var got atomic.Int64
	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		panic(err)
	}
	go func() {
		buf := make([]byte, 2000)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			got.Add(1)
			_, _ = pc.WriteTo([]byte("x"), from) // red answers: the entry sees a reply
		}
	}()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		panic(err)
	}
	dst := &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	put := func(src [4]byte, sport uint16) {
		for syscall.Sendto(fd, pkt(src, sport), 0, dst) != nil {
			time.Sleep(time.Millisecond)
		}
	}
	send := func(src [4]byte, n int) int64 {
		before := got.Load()
		for i := range n {
			put(src, uint16(10000+i))
		}
		time.Sleep(300 * time.Millisecond)
		return got.Load() - before
	}
	ct := func() string {
		b, _ := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
		return string(b[:len(b)-1])
	}
	fmt.Printf("one source, 1000 at once: %d passed\n", send([4]byte{127, 9, 0, 1}, 1000))
	start := time.Now()
	before := got.Load()
	for i := range fill {
		put([4]byte{127, 1 + byte(i>>16), byte(i >> 8), byte(i)}, 4000)
		if i%5000 == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	time.Sleep(500 * time.Millisecond)
	fmt.Printf("%d forged sources, one packet each, in %v: %d passed; tracked connections now %s\n",
		fill, time.Since(start).Round(time.Millisecond), got.Load()-before, ct())
	fmt.Printf("a fresh source, 1000 at once: %d passed\n", send([4]byte{127, 200, 0, 1}, 1000))
	ln, err := net.Listen("tcp4", "127.0.0.1:443")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	ok, fail := 0, 0
	for i := range 200 {
		d := net.Dialer{Timeout: 500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 50, byte(i>>8), byte(i))}}
		c, err := d.Dial("tcp4", "127.0.0.1:443")
		if err != nil {
			fail++
			continue
		}
		ok++
		_ = c.Close()
	}
	fmt.Printf("TCP 443 from fresh users: %d connected, %d failed; tracked connections %s\n", ok, fail, ct())
}
