package bluecmd

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/cmdruid/portalgun/internal/blue"
)

// The lines wildcard-issuer prints on standard error.
const (
	wildcardStagingRefused = "the second authority is for a production certificate; --staging is refused here, and the names other than the wildcard keep the authority chosen at setup"
	wildcardTermsLine      = "the second authority's terms of service: "
	wildcardNoTerms        = "the second authority's directory gives no terms of service address that can be shown"
	wildcardNextAdmin      = "on the admin host, give the line above to: portalgun machine issuer-account <machine>   (the line on standard input)"
	wildcardNextRestart    = "then restart the service (systemctl restart portal-blue) so that it loads the second account"
)

// cmdWildcardIssuer is `portal-blue wildcard-issuer` (SPEC §6, "The
// consumer's certificate"): it opens the machine's second certificate
// account, at a second authority, under which the admin may have the
// machine's wildcard certificate issued, and prints the line that carries it
// to the admin. The first authority, its account and the other names'
// certificates are untouched.
//
// It reads the second authority's directory and prints the address of its
// terms of service on standard error, then requires --agree-tos, then opens
// the account (blue.SetupWildcard). Run again, it prints the same line.
func cmdWildcardIssuer(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("wildcard-issuer")
	agree := fl.Bool("agree-tos", false, "")
	stateDir := fl.String("state", DefaultState, "")
	production := fl.Bool("production", false, "")
	staging := fl.Bool("staging", false, "")
	authority := fl.String("authority", "", "")
	rootsFile := fl.String("authority-roots", "", "")
	caa := fl.String("caa-identity", "", "")
	prof := fl.String("profile", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usageOf(stderr, "wildcard-issuer")
	}
	if *staging {
		return fail(stderr, wildcardStagingRefused)
	}
	if *production == (*authority != "") {
		// Exactly one of the two.
		return usageOf(stderr, "wildcard-issuer")
	}
	dirURL := ProductionCA
	if *authority != "" {
		dirURL = *authority
	}
	var roots *x509.CertPool
	rootsPath := ""
	if *rootsFile != "" {
		var err error
		if rootsPath, roots, err = loadRoots(*rootsFile); err != nil {
			return fail(stderr, "the authority roots file cannot be used: it must be a readable PEM file of certificates")
		}
	}
	// The machine must have been set up; nothing is made before that.
	dir, err := openState(*stateDir, false)
	if err != nil {
		return fail(stderr, message(err, "the state directory cannot be used"))
	}
	first, err := blue.LoadConfig(dir)
	if err != nil {
		return fail(stderr, message(err, "the configuration cannot be read"))
	}
	if first.DirectoryURL == dirURL {
		return fail(stderr, message(blue.ErrSameAuthority, ""))
	}

	ctx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()
	a := blue.Authority{DirectoryURL: dirURL, Roots: roots, Profile: *prof}
	terms, err := blue.AuthorityTerms(ctx, a)
	switch {
	case err == nil:
		fmt.Fprintln(stderr, wildcardTermsLine+terms)
	case errors.Is(err, blue.ErrNoTerms):
		fmt.Fprintln(stderr, wildcardNoTerms)
	default:
		return fail(stderr, message(err, "the second authority's directory could not be read"))
	}
	if !*agree {
		return fail(stderr, message(blue.ErrNotAgreed, ""))
	}
	line, err := blue.SetupWildcard(ctx, dir, blue.WildcardOptions{
		Authority:          a,
		AuthorityRootsFile: rootsPath,
		AgreeTOS:           true,
		CAAIdentity:        *caa,
	})
	if err != nil {
		return fail(stderr, message(err, "wildcard-issuer failed"))
	}
	text, err := line.Encode()
	if err != nil {
		return fail(stderr, "wildcard-issuer failed")
	}
	fmt.Fprintln(stdout, text)
	fmt.Fprintln(stderr, wildcardNextAdmin)
	fmt.Fprintln(stderr, wildcardNextRestart)
	return exitOK
}
