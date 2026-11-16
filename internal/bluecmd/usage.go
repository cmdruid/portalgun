package bluecmd

import (
	"fmt"
	"io"
)

// The full forms of each command, as `help <command>` and a command's own
// usage error print them (phase L, L-20 and L-1): the first line begins
// "usage: ", the others are indented to match. The man page's SYNOPSIS
// lists the same forms.
const (
	formsSetup   = "portal-blue setup <invite> --agree-tos [--state <dir>] [--authority <url> | --staging] [--authority-roots <file>] [--caa-identity <name>]"
	formsIssuer  = "portal-blue wildcard-issuer (--production | --authority <url>) --agree-tos [--state <dir>] [--authority-roots <file>] [--caa-identity <name>] [--profile <name>]"
	formsRun     = "portal-blue run [--state <dir>] [--control <path>] [--dial <host:port>] [--alarm <program>]"
	formsPortals = "portal-blue portals [--control <path>]"
	formsAsk     = "portal-blue ask --to port:<n>|socket:<name> --access public|link|key|link+key [--name <label>[.<wildcard-label>]] [--route <METHOD>[,<METHOD>...]:<path>] [--max-body <bytes>] [--control <path>]\n" +
		"       portal-blue ask --cancel <id> [--control <path>]"
	formsKey = "portal-blue key new <portal> [--ttl <duration>] [--payload <text> | --payload-file <path>] [--control <path>]\n" +
		"       portal-blue key list <portal> [--control <path>]\n" +
		"       portal-blue key revoke <portal> <id> [--control <path>]\n" +
		"       portal-blue key revoke <portal> --all [--control <path>]"
	formsLink = "portal-blue link new <portal> [--ttl 24h] [--uses 1] [--session 12h] [--idle 2h] [--payload <text> | --payload-file <path>] [--control <path>]\n" +
		"       portal-blue link list <portal> [--control <path>]\n" +
		"       portal-blue link revoke <portal> <id> [--control <path>]\n" +
		"       portal-blue link revoke <portal> --all [--control <path>]"
	formsMap   = "portal-blue map <random-name> <port> [--control <path>]"
	formsUnmap = "portal-blue unmap <random-name> [--control <path>]"
	formsHelp  = "portal-blue help [<command>]"
)

// usageLine is the full forms of every command, one after the other: what
// the man page's SYNOPSIS must hold. Its lines after the first are
// indented as the first line's continuation.
const usageLine = "usage: " + formsSetup + "\n" +
	"       " + formsIssuer + "\n" +
	"       " + formsRun + "\n" +
	"       " + formsPortals + "\n" +
	"       " + formsAsk + "\n" +
	"       " + formsKey + "\n" +
	"       " + formsLink + "\n" +
	"       " + formsMap + "\n" +
	"       " + formsUnmap + "\n" +
	"       " + formsHelp

// groupedUsage is what no command, an unknown command and `help` print: the
// commands in groups, one line each, without flags.
const groupedUsage = `usage: portal-blue <command> [...]

set-up, once
  setup <invite>              pair this machine with a gateway
  wildcard-issuer             open the second account for a wildcard certificate

every day
  portals                     list the portals and your pending requests
  ask                         ask the admin for a portal, or withdraw a request
  key new|list|revoke         make, list and end keys of a portal
  link new|list|revoke        make, list and end links of a portal
  map <random-name> <port>    serve a random name on a port
  unmap <random-name>         stop serving a random name

upkeep
  run                         the service, with its control socket

"portal-blue help <command>" shows a command's full forms.`

// formsOf returns the full forms of a command, or "" for a word that is
// not one.
func formsOf(command string) string {
	switch command {
	case "setup":
		return formsSetup
	case "wildcard-issuer":
		return formsIssuer
	case "run":
		return formsRun
	case "portals":
		return formsPortals
	case "ask":
		return formsAsk
	case "key":
		return formsKey
	case "link":
		return formsLink
	case "map":
		return formsMap
	case "unmap":
		return formsUnmap
	case "help":
		return formsHelp
	}
	return ""
}

// usage prints the grouped usage on standard error and returns the usage
// exit status.
func usage(stderr io.Writer) int {
	fmt.Fprintln(stderr, groupedUsage)
	return exitUsage
}

// usageOf prints the full forms of command on standard error and returns
// the usage exit status: a command's own usage error.
func usageOf(stderr io.Writer, command string) int {
	fmt.Fprintln(stderr, "usage: "+formsOf(command))
	return exitUsage
}

// cmdHelp is `portal-blue help [<command>]`: the grouped usage, or one
// command's full forms, on standard output, exit 0. Another word is a usage
// error.
func cmdHelp(args []string, stdout, stderr io.Writer) int {
	switch len(args) {
	case 0:
		fmt.Fprintln(stdout, groupedUsage)
		return exitOK
	case 1:
		if f := formsOf(args[0]); f != "" {
			fmt.Fprintln(stdout, "usage: "+f)
			return exitOK
		}
	}
	return usage(stderr)
}
