package tunnel

import (
	"errors"
	"io"
	"net/netip"
)

// errAddressLine is why a browser stream's opening line was refused. It never
// leaves the package: the stream is closed and Accept goes on.
var errAddressLine = errors.New("tunnel: opening line refused")

// addressLine returns the opening line red writes for browser.
func addressLine(browser netip.AddrPort) ([]byte, bool) {
	if !browser.IsValid() || browser.Addr().Zone() != "" {
		return nil, false
	}
	line := browser.String() + "\n"
	if len(line) > MaxAddressLine {
		return nil, false
	}
	return []byte(line), true
}

// parseAddressLine is the rule for the line's text, without its line feed:
// exactly what netip.AddrPort.String writes, with no zone.
func parseAddressLine(text []byte) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(string(text))
	if err != nil || ap.Addr().Zone() != "" || ap.String() != string(text) {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// readAddressLine reads the opening line from r one byte at a time, so that
// not one byte after the line feed is consumed. The line, with its line feed,
// is at most MaxAddressLine bytes.
func readAddressLine(r io.Reader) (netip.AddrPort, error) {
	var buf [MaxAddressLine]byte
	for n := 0; n < MaxAddressLine; n++ {
		if _, err := io.ReadFull(r, buf[n:n+1]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return netip.AddrPort{}, err
		}
		if buf[n] == '\n' {
			ap, ok := parseAddressLine(buf[:n])
			if !ok {
				return netip.AddrPort{}, errAddressLine
			}
			return ap, nil
		}
	}
	return netip.AddrPort{}, errAddressLine
}
