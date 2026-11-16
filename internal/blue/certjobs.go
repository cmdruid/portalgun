package blue

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// The settings of SPEC §5, "renewal and retry, as the library allows".
const (
	defaultRenewWhenLeft    = 0.5
	defaultCertCheckEvery   = time.Hour
	defaultCertsAtOnce      = 3
	defaultCertRestartEvery = 15 * time.Minute
	defaultCertUrgentEvery  = 4 * time.Hour
	// urgentLeft is how little life a certificate in hand may have left,
	// still failing to renew, before blue starts the library's delays again
	// every certTimes.urgentEvery.
	urgentLeft = 2 * 24 * time.Hour
)

// certTimes are the certificate settings with the defaults filled in.
type certTimes struct {
	// renewWhenLeft is the library's RenewalWindowRatio: the fraction of a
	// certificate's lifetime left when it is renewed, unless the authority's
	// renewal information says sooner.
	renewWhenLeft float64
	// checkEvery is the library's RenewCheckInterval: how often its
	// maintenance looks for certificates to renew.
	checkEvery time.Duration
	// atOnce is how many names may be in their first attempt at once.
	atOnce int
	// restartEvery is the least time, measured, between two restarts of one
	// name's job because a tunnel came up or a grant arrived.
	restartEvery time.Duration
	// urgentEvery is how often, measured, the job of a name whose
	// certificate has less than urgentLeft is restarted while it fails.
	urgentEvery time.Duration
	// challengeWait is how long, measured, blue waits for red to confirm a
	// wildcard's challenge value.
	challengeWait time.Duration
}

func (c Config) certTimes() certTimes {
	r := c.RenewWhenLeft
	if r <= 0 || r >= 1 {
		r = defaultRenewWhenLeft
	}
	return certTimes{
		renewWhenLeft: r,
		checkEvery:    orDefault(c.CertCheckEvery, defaultCertCheckEvery),
		atOnce:        orDefault(c.CertsAtOnce, defaultCertsAtOnce),
		restartEvery:  orDefault(c.CertRestartEvery, defaultCertRestartEvery),
		urgentEvery:   orDefault(c.CertUrgentEvery, defaultCertUrgentEvery),
		challengeWait: orDefault(c.ChallengeWait, defaultChallengeWait),
	}
}

// certView is what the restart rules know of one name at one moment.
type certView struct {
	// waiting is true while the name's job waits its turn and has not
	// started.
	waiting bool
	// valid is true if a certificate valid now, by blue's time, is in hand;
	// left is then how long the latest of them has left, by blue's time.
	valid bool
	left  time.Duration
	// failing is true if the last attempt for the name failed: its job, or
	// the library's maintenance, is in the library's retry loop.
	failing bool
	// restarted is true if the job has been restarted because a tunnel came
	// up or a grant arrived, last at lastRestart (measured time); urgent and
	// lastUrgent likewise for restarts under restartUrgent.
	restarted   bool
	lastRestart time.Duration
	urgent      bool
	lastUrgent  time.Duration
}

// mayStart is the rule of "a few at a time" (SPEC §5): of the names waiting
// their turn, those that may start now, in ascending order, when holding
// names are in their first attempt and at most atOnce may be.
func mayStart(waiting []certSubject, holding, atOnce int) []certSubject {
	free := atOnce - holding
	if free <= 0 || len(waiting) == 0 {
		return nil
	}
	w := slices.Clone(waiting)
	slices.SortFunc(w, compareSubjects)
	return w[:min(free, len(w))]
}

// restartOnChange is the rule of starting the delays again when a tunnel
// comes up or a grant arrives (SPEC §5): a name with no valid certificate in
// hand whose attempts are failing is restarted, but not within every
// (measured) of its last restart for this reason. A name waiting its turn
// has nothing to restart.
func restartOnChange(v certView, now, every time.Duration) bool {
	return !v.waiting && !v.valid && v.failing && (!v.restarted || now-v.lastRestart >= every)
}

// restartUrgent is the rule for a certificate that has less than two days
// left and is still failing to renew (SPEC §5): its job is restarted at once
// and then every every (measured), never more often, which keeps the
// library's delays at thirty minutes or less.
func restartUrgent(v certView, now, every time.Duration) bool {
	return !v.waiting && v.valid && v.left < urgentLeft && v.failing && (!v.urgent || now-v.lastUrgent >= every)
}

// jobRef is carried in the context of each job certJobs starts, so that the
// library's events, which carry that context, tell which job they belong to.
type jobRef struct {
	name certSubject
	id   uint64
}

type jobKey struct{}

// jobOf returns the job whose context ctx is, if it is one of certJobs'.
func jobOf(ctx context.Context) (jobRef, bool) {
	r, ok := ctx.Value(jobKey{}).(jobRef)
	return r, ok
}

// nameJob is what certJobs keeps of one name.
type nameJob struct {
	// waiting: the name waits its turn; no job of it is under way.
	waiting bool
	// running: a job (id, cancel) is under way; holds: it is in its first
	// attempt and holds a place.
	running bool
	holds   bool
	id      uint64
	cancel  context.CancelFunc
	// The restarts made, for restartOnChange and restartUrgent.
	restarted   bool
	lastRestart time.Duration
	urgent      bool
	lastUrgent  time.Duration
}

// certJobs runs one job at a time for each name kept, and decides when each
// starts: a few at a time, in ascending order, and again under the restart
// rules. A job is work(ctx, n), which uses the library's asynchronous calls,
// whose retry loop is the library's own; blue steers it only by when it
// starts a job and by cancelling it and starting another, which begins the
// library's delays from the start.
//
// Every start, the first or a restart, takes a place until the job's first
// attempt ends: the three-at-once rule exists so that a machine that lost its
// state does not ask for everything at once, and a tunnel coming back after
// an outage, restarting every failing name, is the same burst. A restart
// therefore waits its turn like a first start.
type certJobs struct {
	times   certTimes
	elapsed func() time.Duration
	// look tells what the restart rules need of a name: whether a valid
	// certificate is in hand and how long it has left, and whether its
	// attempts are failing. It is never called with mu held.
	look func(certSubject) (valid bool, left time.Duration, failing bool)
	work func(ctx context.Context, n certSubject)
	log  *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	jobs   map[certSubject]*nameJob
	nextID uint64
}

func newCertJobs(times certTimes, elapsed func() time.Duration, log *slog.Logger) *certJobs {
	ctx, cancel := context.WithCancel(context.Background())
	return &certJobs{times: times, elapsed: elapsed, log: log, ctx: ctx, cancel: cancel, jobs: make(map[certSubject]*nameJob)}
}

// set makes want the names kept: a new one waits its turn; one no longer
// wanted is forgotten, its job cancelled if it has one. It returns the names
// forgotten. It starts nothing: the caller decides the restarts a new grant
// brings (restartChanged) and then the names that start, all in one order.
func (s *certJobs) set(want []certSubject) []certSubject {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return nil
	}
	keep := make(map[certSubject]bool, len(want))
	for _, n := range want {
		keep[n] = true
		if _, ok := s.jobs[n]; !ok {
			s.jobs[n] = &nameJob{waiting: true}
		}
	}
	var gone []certSubject
	for n, j := range s.jobs {
		if keep[n] {
			continue
		}
		if j.running {
			j.cancel()
		}
		delete(s.jobs, n)
		gone = append(gone, n)
	}
	return gone
}

// admit starts the names that may start now.
func (s *certJobs) admit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitLocked()
}

// kept reports whether n is one of the names kept.
func (s *certJobs) kept(n certSubject) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.jobs[n]
	return ok
}

// admitLocked starts the names that may start now. The caller holds mu.
func (s *certJobs) admitLocked() {
	if s.ctx.Err() != nil {
		return
	}
	holding := 0
	var waiting []certSubject
	for n, j := range s.jobs {
		if j.holds {
			holding++
		}
		if j.waiting {
			waiting = append(waiting, n)
		}
	}
	for _, n := range mayStart(waiting, holding, s.times.atOnce) {
		s.startLocked(n, s.jobs[n])
	}
}

// startLocked starts a job for n. The caller holds mu.
func (s *certJobs) startLocked(n certSubject, j *nameJob) {
	s.nextID++
	id := s.nextID
	ctx, cancel := context.WithCancel(context.WithValue(s.ctx, jobKey{}, jobRef{name: n, id: id}))
	j.waiting, j.running, j.holds, j.id, j.cancel = false, true, true, id, cancel
	s.wg.Go(func() {
		defer cancel()
		s.work(ctx, n)
		s.ended(n, id)
	})
}

// ended is told that job id of n has returned.
func (s *certJobs) ended(n certSubject, id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[n]
	if !ok || j.id != id || !j.running {
		return
	}
	j.running, j.holds, j.cancel = false, false, nil
	s.admitLocked()
}

// attemptEnded is told that an attempt of the job whose context ctx is
// ended, by success or by failure; the first frees the job's place. Events
// of a job cancelled, or of the library's own maintenance, change nothing.
func (s *certJobs) attemptEnded(ctx context.Context) {
	r, ok := jobOf(ctx)
	if !ok || ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[r.name]
	if !ok || j.id != r.id || !j.holds {
		return
	}
	j.holds = false
	s.admitLocked()
}

// views returns what the restart rules know of every name kept.
func (s *certJobs) views() map[certSubject]certView {
	s.mu.Lock()
	out := make(map[certSubject]certView, len(s.jobs))
	for n, j := range s.jobs {
		out[n] = certView{
			waiting: j.waiting, restarted: j.restarted, lastRestart: j.lastRestart,
			urgent: j.urgent, lastUrgent: j.lastUrgent,
		}
	}
	s.mu.Unlock()
	for n, v := range out {
		v.valid, v.left, v.failing = s.look(n)
		out[n] = v
	}
	return out
}

// restartChanged applies restartOnChange to every name kept, as a tunnel
// came up or a grant arrived (reason), and then starts the names that may
// start: those restarted and those new in a grant wait their turn together.
func (s *certJobs) restartChanged(reason string) {
	now := s.elapsed()
	for n, v := range s.views() {
		if !restartOnChange(v, now, s.times.restartEvery) {
			continue
		}
		s.restart(n, reason, func(j *nameJob) bool {
			if j.restarted && now-j.lastRestart < s.times.restartEvery {
				return false
			}
			j.restarted, j.lastRestart = true, now
			return true
		})
	}
	s.admit()
}

// restartUrgent applies restartUrgent to every name kept. The machine's
// check loop calls it (through magic.tick) every Config.AlarmEvery, a minute
// unless set otherwise, which is fine enough for a rule counted in hours.
func (s *certJobs) restartUrgent() {
	now := s.elapsed()
	for n, v := range s.views() {
		if !restartUrgent(v, now, s.times.urgentEvery) {
			continue
		}
		s.restart(n, "under two days left", func(j *nameJob) bool {
			if j.urgent && now-j.lastUrgent < s.times.urgentEvery {
				return false
			}
			j.urgent, j.lastUrgent = true, now
			return true
		})
	}
	s.admit()
}

// restart cancels n's job, if one is under way, and puts n to wait its turn
// for a new one, if mark (called with mu held, on n's state as it is then)
// agrees; mark records the restart. Nothing of the attempts is changed: a
// restart is not a failure.
func (s *certJobs) restart(n certSubject, reason string, mark func(*nameJob) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	j, ok := s.jobs[n]
	if !ok || j.waiting || !mark(j) {
		return
	}
	if j.running {
		j.cancel()
	}
	j.running, j.holds, j.cancel, j.waiting = false, false, nil, true
	s.log.Info("certificate attempts started again", "name", n.String(), "reason", reason)
}

// stop cancels every job and waits for them.
func (s *certJobs) stop() {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
}
