package admin

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of upgrade-registry and of a registry that must be
// upgraded first.
const (
	msgUpgradeCopy     = "upgrade-registry changes the registry in place, once: copy the admin directory first (cp -a, while no portalgun runs)"
	msgUpgradeAsk      = "Is the copy made, and shall the registry be upgraded now? [y/N]"
	msgUpgradeNotAsked = "refused: nothing was changed; make the copy, then answer y or give --yes"
	msgUpgradeSocket   = "--socket is <old socket name>=<path>"
	msgUpgradeDone     = "refused: the registry is already upgraded; nothing was changed"
	msgUpgradeNone     = "refused: the admin directory holds no registry to upgrade"
	msgUpgradeNeed     = "refused: these sockets need --socket <old socket name>=<path>: "
	msgSchemaOld       = "refused: the registry is of the previous version; run portalgun upgrade-registry first"
	msgSchemaTooOld    = "refused: the registry is too old to upgrade in one step; upgrade it with the phase-M portalgun first, then run portalgun upgrade-registry"
)

// openRefusal is the line printed when the registry cannot be opened for a
// command.
func openRefusal(err error) string {
	switch {
	case errors.Is(err, registry.ErrSchemaOld):
		return msgSchemaOld
	case errors.Is(err, registry.ErrSchemaTooOld):
		return msgSchemaTooOld
	}
	return "the registry cannot be opened"
}

// socketFlag collects the values of each --socket, and whether one was
// not <old socket name>=<path>.
type socketFlag struct {
	m   []registry.SocketMapping
	bad bool
}

func (s *socketFlag) String() string { return "" }

func (s *socketFlag) Set(v string) error {
	old, path, ok := strings.Cut(v, "=")
	if !ok || old == "" || path == "" {
		s.bad = true
	}
	s.m = append(s.m, registry.SocketMapping{Old: old, Path: path})
	return nil
}

// parseUpgradeRegistry reads `upgrade-registry [--socket <old socket
// name>=<path>]... [--yes]`.
func parseUpgradeRegistry(rest []string) parsed {
	fs := newFlagSet("upgrade-registry")
	var sockets socketFlag
	fs.Var(&sockets, "socket", "")
	yes := fs.Bool("yes", false, "")
	pos, ok := parseMixed(fs, rest)
	switch {
	case !ok || len(pos) != 0:
		return usageErr("")
	case sockets.bad:
		return usageErr(msgUpgradeSocket)
	}
	return parsed{bare: true, act: func(r *runner) int { return r.upgradeRegistry(sockets.m, *yes) }}
}

// upgradeRegistry says to copy the admin directory, asks unless yes, and
// upgrades the registry from schema version 10 or 11 (registry.Upgrade),
// printing one line for each portal kept.
func (r *runner) upgradeRegistry(sockets []registry.SocketMapping, yes bool) int {
	if code := r.checkUpgradable(); code != exitOK {
		return code
	}
	r.say("%s", msgUpgradeCopy)
	if !yes {
		r.say("%s", msgUpgradeAsk)
		if !answeredYes(r.env.Stdin) {
			return r.fail(msgUpgradeNotAsked)
		}
	}
	up, err := registry.Upgrade(r.dir, sockets)
	switch {
	case errors.Is(err, registry.ErrUnmapped):
		shownNames := make([]string, len(up.Unmapped))
		for i, n := range up.Unmapped {
			shownNames[i] = shown(n)
		}
		return r.fail(msgUpgradeNeed + strings.Join(shownNames, ", "))
	case errors.Is(err, registry.ErrUpgraded):
		return r.fail(msgUpgradeDone)
	case errors.Is(err, registry.ErrNotFound):
		return r.fail(msgUpgradeNone)
	case errors.Is(err, registry.ErrSchemaTooOld):
		return r.fail(msgSchemaTooOld)
	case err != nil:
		return r.regErr(err)
	}
	for _, n := range up.Kept {
		dest := "wildcard"
		switch n.Dest.Kind {
		case registry.DestPort:
			dest = "port:" + strconv.Itoa(n.Port)
		case registry.DestSocket:
			dest = n.Socket
		}
		r.say("kept %s %s %s", n.Name, n.Blue, dest)
	}
	reg, err := registry.Open(r.dir)
	if err != nil {
		return r.fail(openRefusal(err))
	}
	defer reg.Close()
	r.reg = reg
	r.logAction("upgrade-registry")
	r.say("the registry is upgraded")
	return exitOK
}

// checkUpgradable refuses, before anything is said or asked, a directory that
// holds no registry, one that is already upgraded and one too old to upgrade.
// It changes nothing: it never creates the file.
func (r *runner) checkUpgradable() int {
	if _, err := os.Lstat(filepath.Join(r.dir.Path(), registry.FileName)); errors.Is(err, os.ErrNotExist) {
		return r.fail(msgUpgradeNone)
	}
	reg, err := registry.Open(r.dir)
	switch {
	case err == nil:
		reg.Close()
		return r.fail(msgUpgradeDone)
	case errors.Is(err, registry.ErrSchemaTooOld):
		return r.fail(msgSchemaTooOld)
	}
	return exitOK
}

// answeredYes reports whether the first line of in is "y".
func answeredYes(in io.Reader) bool {
	if in == nil {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(in, 64)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	return strings.TrimSpace(line) == "y"
}
