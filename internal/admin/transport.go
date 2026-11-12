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
	// Push sends file, naming expect as what it replaces (SPEC §10, "a push
	// says what it replaces"): the hash of the statement the admin believes
	// red holds, push.ExpectNone or push.ExpectAny.
	Push(ctx context.Context, destination, expect string, file []byte) ([]byte, error)
	// Status runs red's status command and returns what it wrote, at most
	// push.MaxStatus+1 bytes.
	Status(ctx context.Context, destination string) ([]byte, error)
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

// sshArgs is the whole argument list, in order. "-F none" reads no
// configuration file, so that none on the admin host can change the rest.
// command is the remote command's words, each its own argument after the
// destination; SSH joins them with one space, which is what the far end
// sees as SSH_ORIGINAL_COMMAND.
func (t ExecTransport) sshArgs(destination string, command ...string) []string {
	return append([]string{
		"-T",
		"-F", "none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + filepath.Join(t.Dir, "known_hosts"),
		"-o", "IdentityFile=" + filepath.Join(t.Dir, "keys", "ssh"),
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=15",
		"--", destination,
	}, command...)
}

// Push runs the program with the remote command `push <expect>` and file on
// its standard input, and returns what it wrote to standard output, at most
// push.MaxAnswer+1 bytes (so that an answer that is too long is seen to be).
// An expect that push.ValidExpect refuses is an error, and nothing is run.
// Its standard error is discarded and its environment holds PATH alone. A
// program that could not connect (exit status 255) or could not be run is an
// error; any other exit gives whatever was written, which the caller judges.
func (t ExecTransport) Push(ctx context.Context, destination, expect string, file []byte) ([]byte, error) {
	if !push.ValidExpect(expect) {
		return nil, errors.New("admin: what the push replaces is not in its form")
	}
	return t.run(ctx, destination, file, push.MaxAnswer, push.CommandPush, expect)
}

// Status runs the program with the remote command status and nothing on its
// standard input, and returns what it wrote to standard output, at most
// push.MaxStatus+1 bytes; failures are judged as Push judges them.
func (t ExecTransport) Status(ctx context.Context, destination string) ([]byte, error) {
	return t.run(ctx, destination, nil, push.MaxStatus, push.CommandStatus)
}

// run is the one way the program is run: limit is the longest answer, and
// command the remote command's words.
func (t ExecTransport) run(ctx context.Context, destination string, file []byte, limit int, command ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pushLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.SSH, t.sshArgs(destination, command...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if file != nil {
		cmd.Stdin = bytes.NewReader(file)
	}
	cmd.Stderr = nil
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("admin: cannot run the ssh program")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("admin: cannot run the ssh program")
	}
	out, _ := io.ReadAll(io.LimitReader(stdout, int64(limit)+1))
	if len(out) > limit {
		cancel()
	}
	werr := cmd.Wait()
	if ctx.Err() != nil && len(out) <= limit {
		return nil, errors.New("admin: the ssh program timed out")
	}
	var ee *exec.ExitError
	switch {
	case werr == nil, len(out) > limit:
		return out, nil
	case errors.As(werr, &ee) && ee.ExitCode() != 255 && ee.ExitCode() >= 0:
		return out, nil
	}
	return nil, errors.New("admin: the ssh program failed")
}
