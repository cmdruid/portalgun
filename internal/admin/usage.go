package admin

import "strings"

// The usage of portalgun (SPEC §9, "Proposed for phase L", L-1): the commands
// in three groups, one line each and without flags, and for each command its
// full forms. The man page's SYNOPSIS holds the full forms.

const (
	groupSetUp = "set-up, once"
	groupDaily = "every day"
	groupCare  = "upkeep"
)

// globalUsage is the first line of every usage text.
const globalUsage = "usage: portalgun [--dir <directory>] [--ssh <program>] [--resolver <https URL>] [--resolver-roots <PEM file>] [--signer file|tpm] [--tpm <device>] <command>"

// cmdDoc is one command: the words that name it, its group, its line in the
// grouped usage, and its full forms, one line each.
type cmdDoc struct {
	words, group, short string
	forms               []string
}

// commandDocs lists the commands in the order the usage shows them.
func commandDocs() []cmdDoc {
	return []cmdDoc{
		{"gateway add", groupSetUp, "gateway add <gateway> <login> --zone <zone>", []string{
			"gateway add <gateway> <login> --zone <zone> [--push-host <host>] [--binary <path>] [--ssh-config <file>] [--wait <duration>] [--show]",
			"gateway add <gateway> <ssh-destination> --zone <zone> --by-hand | --prepared <tunnel key>",
		}},
		{"gateway upgrade", groupSetUp, "gateway upgrade <gateway> <login>", []string{
			"gateway upgrade <gateway> <login> (--binary <path> | --show) [--ssh-config <file>]",
		}},
		{"gateway show", groupSetUp, "gateway show <gateway>", []string{"gateway show <gateway>"}},
		{"gateway list", groupSetUp, "gateway list", []string{"gateway list"}},
		{"gateway rm", groupSetUp, "gateway rm <gateway>", []string{"gateway rm <gateway>"}},
		{"machine add", groupSetUp, "machine add <machine> --gateway <gateway> < pairing string", []string{
			"machine add <machine> --gateway <gateway>   (the pairing string on standard input)",
		}},
		{"machine list", groupSetUp, "machine list", []string{"machine list"}},
		{"machine rm", groupSetUp, "machine rm <machine>", []string{"machine rm <machine>"}},
		{"machine issuer-account", groupSetUp, "machine issuer-account <machine> < account line", []string{
			"machine issuer-account <machine>   (the account line on standard input)",
		}},
		{"machine wildcard", groupSetUp, "machine wildcard <machine> --label <label>", []string{
			"machine wildcard <machine> --label <label>",
		}},
		{"open", groupDaily, "open <machine> <socket path | port>", []string{
			"open <machine> <socket path | port> [--open | --restricted]",
			"    [--name <label>[.<wildcard label>]] [--route <METHODS>:<path>] [--max-body <bytes>]",
			"open <machine> <socket path | port> --open --wildcard <label>",
		}},
		{"set", groupDaily, "set <portal> --to | --route | --no-route | --max-body", []string{
			"set <portal> [--to <socket path | port>] [--route <METHODS>:<path> | --no-route]",
			"    [--max-body <bytes>]",
		}},
		{"close", groupDaily, "close <portal>", []string{"close <portal>"}},
		{"release", groupDaily, "release <name>", []string{"release <name> [--accept-old-certificates]"}},
		{"list", groupDaily, "list", []string{"list [--held]"}},
		{"verify", groupDaily, "verify <portal>", []string{"verify <portal>"}},
		{"key add", groupDaily, "key add <portal>", []string{
			"key add <portal> [--file <path>] [--ttl <duration>|<days>d|never]",
		}},
		{"key generate", groupDaily, "key generate <portal>", []string{
			"key generate <portal> [--ttl <duration>|<days>d|never]",
		}},
		{"key list", groupDaily, "key list <portal>", []string{"key list <portal>"}},
		{"key revoke", groupDaily, "key revoke <portal> <id> | --all", []string{
			"key revoke <portal> <id> | key revoke <portal> --all",
		}},
		{"link generate", groupDaily, "link generate <portal>", []string{
			"link generate <portal> [--ttl <duration>] [--uses <n>] [--session <duration>] [--idle <duration>] [--payload <text>]",
		}},
		{"link list", groupDaily, "link list <portal>", []string{"link list <portal>"}},
		{"link revoke", groupDaily, "link revoke <portal> <id> | --all", []string{
			"link revoke <portal> <id> | link revoke <portal> --all",
		}},
		{"revoke", groupDaily, "revoke <portal> --keys | --links | --all", []string{
			"revoke <portal> --keys | --links | --all",
		}},
		{"status", groupCare, "status [<gateway>]", []string{"status [<gateway>]"}},
		{"check", groupCare, "check", []string{"check [--notify <program>]"}},
		{"push", groupCare, "push [<gateway>]", []string{
			"push [<gateway>] | push --reset-clock | push --take-over [<gateway>]",
		}},
		{"help", groupCare, "help [<command>]", []string{"help [<command>]"}},
	}
}

// groupedUsage is the usage with no command, an unknown command, and `help`.
func groupedUsage() string {
	var b strings.Builder
	b.WriteString(globalUsage + "\n")
	group := ""
	for _, c := range commandDocs() {
		if c.group != group {
			group = c.group
			b.WriteString(group + "\n")
		}
		b.WriteString("  " + c.short + "\n")
	}
	b.WriteString("`portalgun help <command>` shows the full forms of a command.\n")
	b.WriteString("Exit status: 0 done, 1 refused or failed, 2 usage error, 3 the change is kept; the push did not go through.\n")
	return b.String()
}

// formsOf is the usage text of the command or group of commands the words
// name ("gateway add", "gateway", "open"), or "" if they name none.
func formsOf(words []string) string {
	key := strings.Join(words, " ")
	var b strings.Builder
	for _, c := range commandDocs() {
		if c.words != key && !strings.HasPrefix(c.words, key+" ") {
			continue
		}
		for _, f := range c.forms {
			b.WriteString("  " + f + "\n")
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "usage: portalgun <command>\n" + b.String()
}
