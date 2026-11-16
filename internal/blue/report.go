package blue

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// When blue reports, and how often it looks at its alarm's conditions
// (SPEC §9, "When blue reports" and "Blue's alarm, exactly").
const (
	defaultReportEvery = 5 * time.Minute
	defaultReportSoon  = 10 * time.Second
	defaultAlarmEvery  = time.Minute
)

// msgReportNotTaken is the one line logged when a report is not taken by red
// within SendTimeout, and the tunnel is ended for it.
const msgReportNotTaken = "tunnel ended: red did not take a report in time"

// reportInput is everything a report is made from, taken in one moment.
type reportInput struct {
	portalKey string
	now       int64 // blue's time
	mem       memory
	// grant is the grant in force and statement the statement held on
	// file, each nil if there is none.
	grant, statement *grant.Held
	certs            []grant.Certificate // one for each certificate kept, in any order
	links            []grant.LinkCount   // one for each link name served, in any order
	requests         []grant.Request     // the pending requests, in any order
	served           []grant.Served      // each name served, in any order
	mapped           []grant.Mapped      // each mapping, in any order
}

// makeReport is the rule of what a report holds (SPEC §4, "blue signs its
// reports"): the whole of the machine's state as in says it. What the machine
// has not accepted is absent; lists are empty, never nil. Nothing in it came
// from red, a browser or the authority as free text: names come from the
// grant, already checked, and error texts are blue's own fixed ones. It is
// written in the newest format blue reads (grant.NewestFormat), which is the
// admin's evidence of the grant formats the machine reads.
func makeReport(in reportInput) *grant.Report {
	r := &grant.Report{
		Format:       grant.NewestFormat,
		PortalKey:    in.portalKey,
		Time:         in.now,
		StateCreated: in.mem.StateCreated,
		Certificates: []grant.Certificate{},
		Links:        []grant.LinkCount{},
		Requests:     []grant.Request{},
		Served:       []grant.Served{},
		Mapped:       []grant.Mapped{},
		Counts: grant.Counts{
			GrantsRefused: in.mem.Refused,
			Displacements: in.mem.Displacements,
			Alarms:        in.mem.Alarms,
		},
	}
	if h := in.grant; h != nil {
		c := *h
		r.Grant = &c
	}
	if h := in.statement; h != nil {
		c := *h
		r.Statement = &c
	}
	if rf := in.mem.LastRefusal; rf != nil {
		c := *rf
		r.LastRefusal = &c
	}
	r.Certificates = append(r.Certificates, in.certs...)
	// By name, and a name's own certificate before the wildcard under it.
	slices.SortFunc(r.Certificates, func(a, b grant.Certificate) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		switch {
		case a.Wildcard == b.Wildcard:
			return 0
		case b.Wildcard:
			return -1
		}
		return 1
	})
	r.Certificates = slices.CompactFunc(r.Certificates, func(a, b grant.Certificate) bool {
		return a.Name == b.Name && a.Wildcard == b.Wildcard
	})
	r.Links = append(r.Links, in.links...)
	slices.SortFunc(r.Links, func(a, b grant.LinkCount) int { return strings.Compare(a.Name, b.Name) })
	r.Links = slices.CompactFunc(r.Links, func(a, b grant.LinkCount) bool { return a.Name == b.Name })
	r.Requests = append(r.Requests, in.requests...)
	slices.SortFunc(r.Requests, func(a, b grant.Request) int { return strings.Compare(a.ID, b.ID) })
	r.Served = append(r.Served, in.served...)
	slices.SortFunc(r.Served, func(a, b grant.Served) int { return strings.Compare(a.Name, b.Name) })
	r.Served = slices.CompactFunc(r.Served, func(a, b grant.Served) bool { return a.Name == b.Name })
	r.Mapped = append(r.Mapped, in.mapped...)
	slices.SortFunc(r.Mapped, func(a, b grant.Mapped) int { return strings.Compare(a.Name, b.Name) })
	r.Mapped = slices.CompactFunc(r.Mapped, func(a, b grant.Mapped) bool { return a.Name == b.Name })
	return r
}

// servedList lists the names blue serves at v (view.lookup): the static and
// fixed names of its grant, and the random names mapped, each with its
// destination and its owner's number: the account the grant says owns the
// entry (grant.Grant.Owner), and for a random name the mapping's owner. A
// name whose port another account holds is still listed as its owner's:
// its connections are refused one by one (ownedDialer), and the admin's
// sign of it is the alarm "owner taken <name>". It is nil for no grant.
func servedList(v view) []grant.Served {
	if v.g == nil {
		return nil
	}
	cands := servedNames(v.g)
	for _, m := range v.x.mappedList() {
		cands = append(cands, m.name)
	}
	var out []grant.Served
	for _, n := range cands {
		d, ok := v.lookup(n)
		if !ok {
			continue
		}
		to := grant.Destination{Kind: grant.DestPort, Port: d.port}
		if d.socket != "" {
			to = grant.Destination{Kind: grant.DestSocket, Socket: d.socket}
		}
		out = append(out, grant.Served{Name: n.String(), To: to, Owner: ownerOf(d)})
	}
	return out
}

// mappedList lists every mapping blue holds, with its random name, its port
// and its owner (SPEC §8: the admin sees mappings). A mapping is listed
// whether or not a grant is in force at the moment: it is blue's state, and
// ends only by the rules of endMappings, unmap and accountsLook.
func mappedList(x *serveExtra) []grant.Mapped {
	var out []grant.Mapped
	for _, m := range x.mappedList() {
		out = append(out, grant.Mapped{Name: m.name.String(), Port: m.port, Owner: m.owner})
	}
	return out
}

// currentReport takes the machine's state as it now stands and makes a
// report of it. The grant it holds is the grant in force, not merely the
// one last accepted: a grant that has expired, or that a restarted blue
// could not read back, is not reported as held, so that `check` sees that
// blue serves nothing. The statement is the one blue holds on file. Both
// are taken under mu, with the memory that records them.
func (p *portal) currentReport() *grant.Report {
	p.mu.Lock()
	mem := p.mem
	now := p.floor.Now(p.clock)
	certs := p.certs
	g, st := p.grant.Load(), p.stmt.Load()
	p.mu.Unlock()
	x := p.extra.Load()
	if g != nil && now >= g.Expires {
		g = nil
	}
	var gh, sh *grant.Held
	if g != nil && g.Serial == mem.Grant.Serial {
		gh = &grant.Held{Serial: mem.Grant.Serial, Hash: mem.Grant.Hash}
	}
	if st != nil && st.Serial == mem.Statement.Serial {
		sh = &grant.Held{Serial: mem.Statement.Serial, Hash: mem.Statement.Hash}
	}
	var cs []grant.Certificate
	for _, n := range servedSubjects(g) {
		// A wildcard's certificate is reported under "<label>.<zone>",
		// marked as the wildcard's.
		c := grant.Certificate{Name: n.name.String(), Wildcard: n.wildcard}
		if certs != nil {
			if t, ok := certs.expiry(n); ok {
				c.NotAfter = t.Unix()
			}
			a := certs.attempts(n)
			if !a.last.IsZero() {
				c.LastAttempt = a.last.Unix()
			}
			c.Failures = min(a.failures, maxReportedFailures)
			c.LastError = a.lastError
		}
		cs = append(cs, c)
	}
	// The counts of links and sessions, by blue's time with the wall
	// clock's precision, as the store judges them; lmu is taken after mu
	// was let go.
	links := p.linkCounts(g, p.timeNow())
	// The pending requests, under rmu alone.
	requests := p.requestList()
	return makeReport(reportInput{portalKey: p.pub.Portal.String(), now: now, mem: mem, grant: gh, statement: sh, certs: cs, links: links, requests: requests,
		served: servedList(view{g: g, x: x}), mapped: mappedList(x)})
}

// maxReportedFailures is the most failures a report may carry.
const maxReportedFailures = 1_000_000

// reportLoop is the one goroutine that sends reports, for the whole of Run:
// it takes each tunnel from tunnels as it comes up and reports on it
// (reportOn) until it ends; while there is none, nothing is sent.
func (p *portal) reportLoop(ctx context.Context, tunnels <-chan *tunnel.Blue) {
	signer, err := signed.Ed25519Signer(p.keys.portal)
	if err != nil {
		p.log.Warn("reports cannot be signed")
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case tb := <-tunnels:
			p.reportOn(ctx, tb, signer)
		}
	}
}

// reportOn sends reports on tb until ctx ends or the tunnel does: one at
// once, then one every reportEvery, and one within reportSoon of each nudge,
// but never two closer than reportSoon. Nudges that arrive while a report is
// due make no more reports. A send that fails is not tried again: the next
// report carries the whole state anyway.
func (p *portal) reportOn(ctx context.Context, tb *tunnel.Blue, signer signed.Signer) {
	every, soon := p.reportTimes()

	// The first report holds everything that happened before it.
	select {
	case <-p.reportNudge:
	default:
	}
	p.sendReport(ctx, tb, signer)
	// last is taken after the report is sent and logged, so that no two
	// are closer together than soon, measured either way.
	last := time.Now()

	periodic := time.NewTimer(every)
	defer periodic.Stop()
	var due *time.Timer
	var dueC <-chan time.Time
	defer func() {
		if due != nil {
			due.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tb.Done():
			return
		case <-p.reportNudge:
			if dueC != nil {
				continue
			}
			due = time.NewTimer(max(time.Until(last.Add(soon)), 0))
			dueC = due.C
			continue
		case <-periodic.C:
			if due != nil {
				due.Stop()
				due, dueC = nil, nil
			}
		case <-dueC:
			due, dueC = nil, nil
		}
		p.sendReport(ctx, tb, signer)
		last = time.Now()
		periodic.Reset(every)
	}
}

// sendReport makes, signs and sends one report. A report that would break
// the report's rules is not sent.
func (p *portal) sendReport(ctx context.Context, tb *tunnel.Blue, signer signed.Signer) {
	payload, err := p.currentReport().Marshal()
	if err != nil {
		p.log.Warn("report not sent", "reason", "it would break the report's rules")
		return
	}
	env, err := signed.Seal(signed.Report, payload, signer)
	if err != nil {
		p.log.Warn("report not sent", "reason", "it could not be signed")
		return
	}
	// Each send is bounded: a red that keeps the tunnel alive but does not
	// read its control stream would otherwise stall reporting for good,
	// without a word. A send not done in time ends the tunnel; blue then
	// connects again by its ordinary rule (reconnect).
	sctx, cancel := context.WithTimeout(ctx, p.cfg.sendTimeout())
	err = tb.Send(sctx, tunnel.Message{Type: tunnel.TypeReport, Envelope: env})
	// Timed out by what Send reports, not by sctx afterwards: its timer for
	// the deadline may not have run yet when the tunnel's has.
	timedOut := errors.Is(err, context.DeadlineExceeded)
	cancel()
	if err != nil {
		switch {
		case ctx.Err() != nil:
		case timedOut:
			p.log.Warn(msgReportNotTaken)
			_ = tb.Close()
		default:
			p.log.Warn("report not sent", "reason", "the tunnel did not take it")
		}
		return
	}
	p.log.Info("report sent")
}

// nudgeReport tells reportLoop that something a report holds has changed.
// It never blocks.
func (p *portal) nudgeReport() {
	select {
	case p.reportNudge <- struct{}{}:
	default:
	}
}

// reportTimes returns how often blue reports with nothing changed, and the
// least time between two reports. A periodic report never comes sooner than
// that least time either.
func (p *portal) reportTimes() (every, soon time.Duration) {
	every, soon = p.cfg.ReportEvery, p.cfg.ReportSoon
	if every <= 0 {
		every = defaultReportEvery
	}
	if soon <= 0 {
		soon = defaultReportSoon
	}
	return max(every, soon), soon
}
