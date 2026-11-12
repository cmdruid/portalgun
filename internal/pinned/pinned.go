//go:build pinned

// Package pinned holds the module's place for dependencies that the plan has
// chosen (docs/PLAN.md, "Libraries") but that no package imports yet, so that
// their versions and checksums are fixed from the first commit. It is never
// built. Remove an import here when real code starts to import the package.
package pinned

import (
	_ "github.com/caddyserver/certmagic"
	_ "github.com/google/go-tpm/tpm2"
	_ "github.com/libp2p/go-yamux/v5"
	_ "github.com/miekg/dns"
	_ "golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)
