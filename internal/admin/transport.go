package admin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/cmdruid/portalgun/internal/push"
)

// Transport carries a pushed file to a red portal and brings back the bytes
// of red's answer. Whatever it returns is hostile input.
type Transport interface {
	Push(ctx context.Context, destination string, file []byte) ([]byte, error)
}

// pushLimit is how long one push may take, connecting included.
const pushLimit = 90 * time.Second

// ExecTransport runs the SSH program (SPEC §9), with its options fixed.
type ExecTransport struct {
	// SSH is the program to run.
	SSH string
	// Dir is the admin directory, which holds known_hosts and keys/ssh.
	Dir string
}

// sshArgs is the whole argument list, in order.
func (t ExecTransport) sshArgs(destination string) []string {
	return []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + filepath.Join(t.Dir, "known_hosts"),
		"-o", "IdentityFile=" + filepath.Join(t.Dir, "keys", "ssh"),
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=15",
		"--", destination, push.CommandPush,
	}
}

// Push runs the program with file on its standard input and returns what it
// wrote to standard output, at most push.MaxAnswer+1 bytes (so that an answer
// that is too long is seen to be). Its standard error is discarded and its
// environment holds PATH alone. A program that could not connect (exit status
// 255) or could not be run is an error; any other exit gives whatever was
// written, which the caller judges.
func (t ExecTransport) Push(ctx context.Context, destination string, file []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pushLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.SSH, t.sshArgs(destination)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Stdin = bytes.NewReader(file)
	cmd.Stderr = nil
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("admin: cannot run the ssh program")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("admin: cannot run the ssh program")
	}
	out, _ := io.ReadAll(io.LimitReader(stdout, push.MaxAnswer+1))
	if len(out) > push.MaxAnswer {
		cancel()
	}
	werr := cmd.Wait()
	if ctx.Err() != nil && len(out) <= push.MaxAnswer {
		return nil, errors.New("admin: the push timed out")
	}
	var ee *exec.ExitError
	switch {
	case werr == nil, len(out) > push.MaxAnswer:
		return out, nil
	case errors.As(werr, &ee) && ee.ExitCode() != 255 && ee.ExitCode() >= 0:
		return out, nil
	}
	return nil, errors.New("admin: the ssh program failed")
}
