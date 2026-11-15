package blue

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/names"
)

// The kinds of blue's alarm (SPEC §9, "Blue's alarm, exactly", and §5,
// "reconnection and displacement").
const (
	alarmGrantOverdue = "grant-overdue"
	alarmRefused      = "refused"
	alarmClockBehind  = "clock-behind"
	alarmCertificate  = "certificate"
	alarmDisplaced    = "displaced"
	// alarmLinks is raised when the links file could not be read at start,
	// a change to the links could not be saved, or a name's account no
	// longer holds its number (SPEC §6, "Before phase B is built", items 3
	// and 9).
	alarmLinks = "links"
	// alarmKeys is raised, as the links alarm is, when the keys file could
	// not be read at start ("keys unread": blue started with no keys) or a
	// change to the keys could not be saved ("keys unsaved").
	alarmKeys = "keys"
	// alarmRequests is raised when the requests file could not be read at
	// start ("requests unread"): blue started with no pending requests.
	alarmRequests = "requests"
	// alarmMappings is raised when the mappings file could not be read at
	// start ("mappings unread"), or an ending of a mapping could not be
	// saved ("mappings unsaved").
	alarmMappings = "mappings"
	// alarmOwner is raised when another account accepts a connection to
	// the port of a served name that has an owner, or a mapping ends because
	// its account changed ("owner taken <name>"), and when the kernel could
	// not be asked, or the account file read, to know ("owner unknown").
	// Nothing is ended or held by it: each such connection is refused.
	alarmOwner = "owner"
	// alarmKernel is raised when a request to a socket was refused because
	// the kernel did not answer blue's question about who accepted its
	// connection within the connection's wait ("kernel slow"). Nothing is
	// wrong with any owner. The kernel answers that question by walking
	// every Unix socket on the machine: look for an account holding very
	// many Unix sockets (`ss -x | wc -l` counts them, `ss -xp` says whose).
	alarmKernel = "kernel"
	// alarmMemory is raised while what blue acts on is not recorded
	// ("memory unsaved"): the grant in force, or the statement held, that
	// blue accepted but could not write, or record in its memory file, in
	// its state directory (SPEC §6, "Before phase B is built", item 9, as
	// changed by the owner on 2026-11-14). A restart would bring back what
	// was recorded before it until red sends it again. It lasts until the
	// periodic pass records both.
	alarmMemory = "memory"
)

// The details of the memory alarm, the word after its kind.
const (
	memoryUnsaved = "unsaved" // the grant in force or the statement held is not recorded
)

// alarmSockets is raised while the directory of sockets holds the file of
// a granted socket name that is not its owner's (another account made it
// first: the owner's service cannot bind), more than strayAllowance files
// that are no granted name's socket, or more names than blue reads at one
// look ("sockets strays"). Blue removes nothing. What to do: as root, list
// the directory (ls -la /run/portal-blue-sockets) and remove what is not a
// granted name's socket owned by that name's account. It clears at the
// first look that finds none of this.
const alarmSockets = "sockets"

// The details of the sockets alarm, the word after its kind.
const (
	socketsStrays = "strays" // files in the directory of sockets that do not belong there
)

// The details of the kernel alarm, the word after its kind.
const (
	kernelSlow = "slow" // the kernel did not answer about a socket in time
)

// The details of the links alarm, the word after its kind. linksAccount is
// followed by the name.
const (
	linksUnread  = "unread"  // the links file could not be read at start; blue started with none
	linksUnsaved = "unsaved" // a change to the links could not be saved
	linksAccount = "account" // a name's account no longer holds its number
)

// The details of the keys alarm, the word after its kind.
const (
	keysUnread  = "unread"  // the keys file could not be read at start; blue started with none
	keysUnsaved = "unsaved" // a change to the keys could not be saved
)

// The words that follow a kind on an alarm's line, where one applies. A
// certificate's alarm is followed by its name instead.
const (
	overdueOld  = "old"  // the grant last accepted was signed too long ago
	overdueNone = "none" // no grant ever accepted, and the state is that old
)

const (
	// alarmPrefix begins every line given to the alarm program.
	alarmPrefix = "portal-blue alarm: "
	// alarmGap is the least time between two raisings of one kind (for
	// certificate, of one name), whatever happens.
	alarmGap = time.Hour
	// alarmAgain is how often a kind is raised again while its cause lasts.
	alarmAgain = 24 * time.Hour
	// certificateRoom is how many certificate alarms may wait for the alarm
	// program; every other kind has room for one. A crowd of names in
	// trouble cannot push out an alarm of another kind.
	certificateRoom = 4
	// linksRoom is how many links alarms may wait: one for each of its
	// details.
	linksRoom = 3
	// mappingsRoom and ownerRoom are how many mappings and owner alarms may
	// wait: one for each detail.
	mappingsRoom = 2
	ownerRoom    = 2
	keysRoom     = 2
	// overdueAfter is how old, in seconds of blue's time, the grant last
	// accepted (or with none ever, the state) may be before the alarm is
	// raised.
	overdueAfter = 8 * 24 * 3600
	// certificateLeft is how much life, in seconds, a certificate in hand
	// may have left before the alarm is raised.
	certificateLeft = 2 * 24 * 3600
	// certificateFailures is how many attempts in a row may fail before the
	// alarm is raised.
	certificateFailures = 3
)

// alarmState is what blue keeps of one kind of alarm (for certificate, of
// one name) to decide when to raise it. Times are measured time
// (clock.Elapsed), which a clock set back does not move.
type alarmState struct {
	active  bool          // the cause was present when last looked at
	pending bool          // the cause has appeared, or an event happened, and no alarm has been raised for it yet
	raised  bool          // the alarm has been raised at least once
	last    time.Duration // when it was last raised
}

// observe judges a condition that is either present or not at now: it is
// raised when it appears, again every alarmAgain while it lasts, and never
// within alarmGap of the last raising. A cause that appears within alarmGap
// stays pending and is raised once the gap has passed, if it still lasts.
func (s alarmState) observe(present bool, now time.Duration) (alarmState, bool) {
	if !present {
		s.active, s.pending = false, false
		return s, false
	}
	if !s.active {
		s.active, s.pending = true, true
	}
	return s.fire(now)
}

// event judges a cause that happens rather than lasts, such as a refusal:
// it is raised at once unless the last raising was within alarmGap, in
// which case it stays pending until the gap has passed (poke).
func (s alarmState) event(now time.Duration) (alarmState, bool) {
	s.pending = true
	return s.fire(now)
}

// poke raises a pending alarm whose gap has passed, and a lasting one that
// is due again.
func (s alarmState) poke(now time.Duration) (alarmState, bool) {
	return s.fire(now)
}

func (s alarmState) fire(now time.Duration) (alarmState, bool) {
	if s.raised && now-s.last < alarmGap {
		return s, false
	}
	if s.pending || (s.active && s.raised && now-s.last >= alarmAgain) {
		s.pending, s.raised, s.last = false, true, now
		return s, true
	}
	return s, false
}

// grantOverdue is the rule of the grant-overdue alarm at now, blue's time:
// signed is the signing time of the grant blue last accepted, or 0 if it has
// accepted none; created is when the state was created. It returns whether
// the alarm's cause is present, and the word that goes on its line. It does
// not depend on whether the grant is in force at this moment, so a restart,
// before red has sent anything, raises nothing that was not due before it.
func grantOverdue(signed, created, now int64) (bool, string) {
	if signed > 0 {
		return now-signed > overdueAfter, overdueOld
	}
	return now-created > overdueAfter, overdueNone
}

// certificateTrouble is the rule of a name's certificate alarm at now,
// blue's time: notAfter is when the certificate in hand expires (0 if there
// is none), failures how many attempts in a row have failed.
func certificateTrouble(notAfter int64, failures int, now int64) bool {
	if failures >= certificateFailures {
		return true
	}
	return notAfter > 0 && notAfter-now < certificateLeft
}

// alarmEntry is an alarmState with the word that goes on its line, and its
// kind where that is not its key.
type alarmEntry struct {
	state alarmState
	word  string
	kind  string
}

// alarmCondition looks at a condition of kind: present or not at at, the
// measured time of the reading the condition was judged from. For
// certificate, word is the name and each name is judged on its own.
func (p *portal) alarmCondition(kind, word string, present bool, at time.Duration) {
	key := kind
	if kind == alarmCertificate {
		key = kind + " " + word
	}
	p.amu.Lock()
	e := p.alarmStates[key]
	s, raise := e.state.observe(present, at)
	if !present && !s.raised {
		delete(p.alarmStates, key)
	} else {
		p.alarmStates[key] = alarmEntry{state: s, word: word}
	}
	p.amu.Unlock()
	if raise {
		p.raise(kind, word)
	}
}

// alarmEvent records a cause of kind that happened now.
func (p *portal) alarmEvent(kind, word string) {
	p.alarmEventAs(kind, kind, word)
}

// alarmEventAs records a cause of kind that happened now, judged under key:
// each key has its own rate, so that one detail of a kind (links) cannot
// hold back another.
func (p *portal) alarmEventAs(key, kind, word string) {
	p.amu.Lock()
	e := p.alarmStates[key]
	s, raise := e.state.event(p.clock.Elapsed())
	p.alarmStates[key] = alarmEntry{state: s, word: word, kind: kind}
	p.amu.Unlock()
	if raise {
		p.raise(kind, word)
	}
}

// alarmPoke raises a pending event under key whose gap has passed.
func (p *portal) alarmPoke(key string) {
	p.amu.Lock()
	e, ok := p.alarmStates[key]
	if !ok {
		p.amu.Unlock()
		return
	}
	s, raise := e.state.poke(p.clock.Elapsed())
	e.state = s
	p.alarmStates[key] = e
	p.amu.Unlock()
	kind := e.kind
	if kind == "" {
		kind = key
	}
	if raise {
		p.raise(kind, e.word)
	}
}

// alarmPokeLinks pokes every key of the links kind.
func (p *portal) alarmPokeLinks() {
	p.alarmPokeKind(alarmLinks)
}

// alarmPokeKind pokes every key of kind.
func (p *portal) alarmPokeKind(kind string) {
	var keys []string
	p.amu.Lock()
	for key, e := range p.alarmStates {
		if e.kind == kind {
			keys = append(keys, key)
		}
	}
	p.amu.Unlock()
	for _, k := range keys {
		p.alarmPoke(k)
	}
}

// alarmLinks raises the links alarm with detail (linksUnread, linksUnsaved,
// linksAccount), and for linksAccount the name. Each detail, and for
// linksAccount each name, has its own rate.
func (p *portal) alarmLinks(detail string, name string) {
	word := detail
	if name != "" {
		word += " " + name
	}
	p.alarmEventAs(alarmLinks+" "+word, alarmLinks, word)
}

// alarmKeys raises the keys alarm with detail (keysUnread, keysUnsaved);
// each detail has its own rate.
func (p *portal) alarmKeys(detail string) {
	p.alarmEventAs(alarmKeys+" "+detail, alarmKeys, detail)
}

// alarmRequests raises the requests alarm with detail (requestsUnread).
func (p *portal) alarmRequests(detail string) {
	p.alarmEventAs(alarmRequests+" "+detail, alarmRequests, detail)
}

// alarmMappings raises the mappings alarm with detail (mappingsUnread,
// mappingsUnsaved); each detail has its own rate.
func (p *portal) alarmMappings(detail string) {
	p.alarmEventAs(alarmMappings+" "+detail, alarmMappings, detail)
}

// alarmOwnerOf raises the owner alarm with detail (ownerWordTaken, ownerWordUnknown),
// and for ownerWordTaken the name; each detail, and for ownerTaken each name,
// has its own rate.
func (p *portal) alarmOwnerOf(detail string, name string) {
	word := detail
	if name != "" {
		word += " " + name
	}
	p.alarmEventAs(alarmOwner+" "+word, alarmOwner, word)
}

// alarmAccountMoved raises the links alarm for name, whose account no longer
// holds its number, once until a new grant is accepted (SPEC §6, "Before
// phase B is built", item 3): a caller asking again and again raises it
// once.
func (p *portal) alarmAccountMoved(name string) {
	n, err := names.Parse(name)
	if err != nil {
		return
	}
	p.amu.Lock()
	first := !p.accountAlarmed[n]
	p.accountAlarmed[n] = true
	p.amu.Unlock()
	if first {
		p.alarmLinks(linksAccount, n.String())
	}
}

// alarmCertificates looks at the certificate alarm of every certificate:
// those in troubled (each as certSubject.String gives it: a name, or
// "*.<label>.<zone>") have its cause, every other it has seen before does
// not, as judged at at.
func (p *portal) alarmCertificates(troubled []string, at time.Duration) {
	in := make(map[string]bool, len(troubled))
	for _, n := range troubled {
		in[n] = true
	}
	var gone []string
	p.amu.Lock()
	for key, e := range p.alarmStates {
		if key != alarmCertificate+" "+e.word || e.word == "" {
			continue
		}
		if !in[e.word] {
			gone = append(gone, e.word)
		}
	}
	p.amu.Unlock()
	for _, n := range troubled {
		p.alarmCondition(alarmCertificate, n, true, at)
	}
	for _, w := range gone {
		p.alarmCondition(alarmCertificate, w, false, at)
	}
}

// raise raises blue's alarm of kind: one log entry, one more on the count in
// the memory file, one line for the alarm program, and a report soon. word is
// a fixed word or a name from the grant, already checked; nothing else from
// outside is ever on the line. It is never called with a lock held.
func (p *portal) raise(kind, word string) {
	line := alarmPrefix + kind
	if word != "" {
		line += " " + word
	}
	p.log.Warn("alarm raised", "kind", kind, "detail", word)

	if err := p.update(func(m *memory) { m.Alarms++ }); err != nil {
		p.log.Warn("alarm count not recorded", "reason", "could not be recorded")
	}

	if p.cfg.Alarm != nil && !p.alarms.push(kind, line) {
		p.log.Warn("alarm not passed to the alarm program", "reason", "too many waiting", "kind", kind)
	}
	p.nudgeReport()
}

// alarmQueue holds the lines waiting for the alarm program, in the order
// they were raised, with room for certificateRoom of the certificate kind
// and one of each other kind. A certificate alarm that finds no room is
// counted, and the next certificate alarm delivered says how many names are
// in trouble.
type alarmQueue struct {
	mu      sync.Mutex
	lines   []queuedAlarm
	waiting map[string]int
	dropped int // certificate alarms that found no room since one was delivered
	// ready is sent on, without blocking, when a line is added.
	ready chan struct{}
}

type queuedAlarm struct {
	kind, line string
}

func newAlarmQueue() *alarmQueue {
	return &alarmQueue{waiting: make(map[string]int), ready: make(chan struct{}, 1)}
}

// push adds line, of kind, if its kind has room, and reports whether it did.
func (q *alarmQueue) push(kind, line string) bool {
	room := 1
	switch kind {
	case alarmCertificate:
		room = certificateRoom
	case alarmLinks:
		room = linksRoom
	case alarmMappings:
		room = mappingsRoom
	case alarmOwner:
		room = ownerRoom
	case alarmKeys:
		room = keysRoom
	}
	q.mu.Lock()
	if q.waiting[kind] >= room {
		if kind == alarmCertificate {
			q.dropped++
		}
		q.mu.Unlock()
		return false
	}
	q.waiting[kind]++
	q.lines = append(q.lines, queuedAlarm{kind: kind, line: line})
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
	return true
}

// pop takes the oldest line, and for a certificate alarm whether others
// found no room before it.
func (q *alarmQueue) pop() (line string, crowded, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.lines) == 0 {
		return "", false, false
	}
	a := q.lines[0]
	q.lines[0] = queuedAlarm{}
	q.lines = q.lines[1:]
	q.waiting[a.kind]--
	if a.kind == alarmCertificate && q.dropped > 0 {
		q.dropped, crowded = 0, true
	}
	return a.line, crowded, true
}

// namesInTrouble counts the names whose certificate alarm's cause is
// present.
func (p *portal) namesInTrouble() int {
	p.amu.Lock()
	defer p.amu.Unlock()
	n := 0
	for key, e := range p.alarmStates {
		if strings.HasPrefix(key, alarmCertificate+" ") && e.state.active {
			n++
		}
	}
	return n
}

// deliverAlarms gives each alarm line to cfg.Alarm, one call at a time, until
// ctx ends. It is the only caller of cfg.Alarm, so a slow alarm program holds
// up nothing but later alarms, which wait in alarms.
func (p *portal) deliverAlarms(ctx context.Context) {
	if p.cfg.Alarm == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.alarms.ready:
		}
		for ctx.Err() == nil {
			line, crowded, ok := p.alarms.pop()
			if !ok {
				break
			}
			if crowded {
				line += " (" + strconv.Itoa(p.namesInTrouble()) + " names in trouble)"
			}
			p.cfg.Alarm(ctx, line)
		}
	}
}

// checkLoop looks at the conditions that depend on time passing: at once,
// every alarmEvery, and whenever something nudges it, until ctx ends.
func (p *portal) checkLoop(ctx context.Context) {
	t := time.NewTicker(p.alarmEvery())
	defer t.Stop()
	p.checkAlarms()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.checkNudge:
		}
		p.checkAlarms()
	}
}

// checkAlarms looks at every condition of blue's alarm once, all judged
// from one reading of the clock, taken with the floor: the wall time and the
// measured time are never read apart for one judgement.
func (p *portal) checkAlarms() {
	p.mu.Lock()
	r := clock.Read(p.clock)
	behind := p.floor.ClockBehindAt(r, clockSlack)
	now := p.floor.NowAt(r)
	created, signedAt := p.mem.StateCreated, p.mem.GrantSigned
	unsaved := p.unsaved != nil || p.unsavedStmt != nil
	certs := p.certs
	p.mu.Unlock()
	p.alarmCondition(alarmClockBehind, "", behind, r.Elapsed)

	// The grant in force at that reading (inForce, at the time now).
	g := p.grant.Load()
	if g != nil && now >= g.Expires {
		g = nil
	}
	overdue, word := grantOverdue(signedAt, created, now)
	p.alarmCondition(alarmGrantOverdue, word, overdue, r.Elapsed)
	p.alarmCondition(alarmMemory, memoryUnsaved, unsaved, r.Elapsed)

	p.alarmPoke(alarmRefused)
	p.alarmPoke(alarmDisplaced)
	p.alarmPokeLinks()
	p.alarmPoke(alarmRequests + " " + requestsUnread)
	p.alarmPokeKind(alarmMappings)
	p.alarmPokeKind(alarmOwner)
	p.alarmPokeKind(alarmKeys)
	p.alarmPokeKind(alarmKernel)

	if certs == nil {
		// Not running: nothing is known of certificates.
		return
	}
	var troubled []string
	for _, n := range servedSubjects(g) {
		var notAfter int64
		if t, ok := certs.expiry(n); ok {
			notAfter = t.Unix()
		}
		if certificateTrouble(notAfter, certs.attempts(n).failures, now) {
			troubled = append(troubled, n.String())
		}
	}
	p.alarmCertificates(troubled, r.Elapsed)
	// The certificate rules that depend on time passing run here too
	// (restartUrgent): this loop already looks every AlarmEvery.
	certs.tick()
}

// nudgeChecks asks checkLoop to look at the conditions again soon. It never
// blocks.
func (p *portal) nudgeChecks() {
	select {
	case p.checkNudge <- struct{}{}:
	default:
	}
}

// certChanged is called by the certificate source when an attempt starts,
// succeeds or fails. It never blocks.
func (p *portal) certChanged() {
	p.nudgeReport()
	p.nudgeChecks()
}

func (p *portal) alarmEvery() time.Duration {
	if p.cfg.AlarmEvery > 0 {
		return p.cfg.AlarmEvery
	}
	return defaultAlarmEvery
}
