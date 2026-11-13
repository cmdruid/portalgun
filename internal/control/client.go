package control

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

// The errors of Call. None holds the path or what the service sent.
var (
	// ErrNoService: nothing could be reached at the socket's path.
	ErrNoService = errors.New("control: the service cannot be reached")
	// ErrCall: the request could not be sent or the answer not read.
	ErrCall = errors.New("control: the request failed")
)

// callTimeout bounds a call whose context has no deadline.
const callTimeout = 10 * time.Second

// Call sends request to the socket at path and returns the answer, which is
// at most MaxAnswer bytes; a longer one fails with ErrAnswer. The request
// must be at most MaxRequest bytes.
func Call(ctx context.Context, path string, request []byte) ([]byte, error) {
	if len(request) > MaxRequest {
		return nil, ErrRequest
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, callTimeout)
		defer cancel()
	}
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, ErrNoService
	}
	c := nc.(*net.UnixConn)
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	// A service may answer and close before it reads the request, as it
	// does when it refuses a caller at once: the request then cannot be
	// written, or the connection is reset once the answer is read. What
	// was answered is returned all the same, for the caller to parse.
	_, werr := c.Write(request)
	if werr == nil {
		werr = c.CloseWrite()
	}
	out, err := io.ReadAll(io.LimitReader(c, MaxAnswer+1))
	if len(out) > MaxAnswer {
		return nil, ErrAnswer
	}
	if (err != nil || werr != nil) && len(out) == 0 {
		return nil, ErrCall
	}
	if err != nil && ctx.Err() != nil {
		return nil, ErrCall
	}
	return out, nil
}
