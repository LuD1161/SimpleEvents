package scenario

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// evFacts is what the state phase learned about one event over every variant and pass, for the metadata checks.
type evFacts struct {
	exists    bool
	visible   bool
	hiddenWhy string
}

// variantFacts is what one variant (one assignment of decisions) shows.
type variantFacts struct {
	desc           string
	visibleEvents  int
	visibleDetects int
}

// pass is the state of one walk over the events for one assignment of the decisions.
type pass struct {
	p       *program
	assign  []int
	grp     int // the local pass index, for messages
	st      []string
	attrs   []map[string]string
	count   map[int]int
	changes [][]change
	desc    string
	vf      *variantFacts
	fires   []bool         // filled by simulate: the events that occur
	free    map[[2]int]int // Resolve's draws for fields that no rule reads: (event, field) -> option
}

type change struct {
	ev   int
	kind string
}

// stateCheck walks every file-level variant, and within each the local passes that give every iteration each of
// its own outcomes, running each entity's state machine (design 5.2).
func (c *checker) stateCheck(p *program) {
	if p.order == nil {
		return
	}
	p.facts = make([]evFacts, len(p.evs))
	var global []*atom
	byGroup := map[int][]*atom{}
	for _, a := range p.atoms {
		if a.group < 0 {
			global = append(global, a)
		} else {
			byGroup[a.group] = append(byGroup[a.group], a)
		}
	}
	p.checkStatic()
	assign := make([]int, len(p.atoms))
	var walk func(i int)
	walk = func(i int) {
		if i < len(global) {
			for v := range global[i].domain {
				assign[global[i].id] = v
				walk(i + 1)
			}
			return
		}
		for k := 0; k < max(p.localPasses, 1); k++ {
			for _, atoms := range byGroup {
				n := k
				for _, a := range atoms {
					assign[a.id] = n % len(a.domain)
					n /= len(a.domain)
				}
			}
			p.runPass(slices.Clone(assign), k)
			c.tele.StatePasses++
		}
	}
	walk(0)
}

// checkStatic runs the checks that do not depend on a variant: ownership and deletes of bound entities.
func (p *program) checkStatic() {
	c := p.c
	for _, ev := range p.evs {
		a := ev.act
		// a credential belongs to the actor
		if ev.cred >= 0 {
			cr := p.ents[ev.cred]
			kp := ev.it.keys[ev.credKey]
			owner := "no one in this file"
			if cr.parent >= 0 {
				owner = p.ents[cr.parent].name
			}
			person := ev.actor >= 0 && p.ents[ev.actor].typ.name == "person"
			switch {
			case ev.actor < 0:
				c.errf(StateOwner, ev.file, kp, "%s: a service actor signs with no credential", ev.desc)
			case person && ev.credKey != "credential":
				// a person's credential belongs to the person's identity in the provider
				if cr.parent < 0 || p.ents[cr.parent].person != ev.actor {
					c.errf(StateOwner, ev.file, kp, "%s: %s %s belongs to %s, which is not an identity of %s", ev.desc, ev.credKey, cr.name, owner, p.ents[ev.actor].name)
				} else if n := ev.it.Common["as"]; n != nil && ev.ident >= 0 && cr.parent != ev.ident {
					// the identity that acts and the one the token belongs to are the same account
					c.errf(StateOwner, ev.file, kp, "%s: %s %s belongs to %s, but as: names %s; the token signs as its own identity",
						ev.desc, ev.credKey, cr.name, owner, p.ents[ev.ident].name)
				}
			case !p.ents[ev.actor].typ.Actor || p.ents[ev.actor].typ.Lifetime != nil || person:
				c.errf(StateOwner, ev.file, kp, "%s: a %s signs as itself and takes no credential", ev.desc, p.ents[ev.actor].typ.name)
			case cr.parent != ev.actor:
				c.errf(StateOwner, ev.file, kp, "%s: credential %s belongs to %s, not to actor %s", ev.desc, cr.name, owner, p.ents[ev.actor].name)
			}
		}
		// a child named with its parent type in the same event belongs to it
		for _, xf := range ev.fields {
			if xf.ent < 0 || a.Creates[xf.key] != nil {
				continue
			}
			x := p.ents[xf.ent]
			if x.typ.Parent == "" {
				continue
			}
			for _, yf := range ev.fields {
				if yf.ent < 0 || yf.key == xf.key || p.ents[yf.ent].typ.name != x.typ.Parent {
					continue
				}
				if x.parent != yf.ent {
					c.errf(StateOwner, ev.file, at(xf.n), "%s: %s %s does not belong to %s %s", ev.desc, xf.key, x.name, yf.key, p.ents[yf.ent].name)
				}
			}
		}
		// a delete of a bound entity needs a type whose deletion the plan tracks
		for _, t := range a.Transitions {
			for _, xf := range ev.fields {
				if xf.key != t.Entity || xf.ent < 0 {
					continue
				}
				x := p.ents[xf.ent]
				if x.bound && slices.Contains(x.typ.Terminal, t.To) && !x.typ.DeletableWhenBound {
					c.errf(StateTracked, ev.file, ev.it.pos, "%s deletes %s, a bound %s; the frozen plan does not track deletes of that type, so later traffic would still see it. Create the %s in the file instead",
						ev.desc, x.name, x.typ.name, x.typ.name)
				}
			}
		}
		// the entity an event creates is not bound
		for k := range a.Creates {
			for _, xf := range ev.fields {
				if xf.key == k && xf.ent >= 0 && !p.ents[xf.ent].created {
					c.errf(TypeValue, ev.file, at(xf.n), "%s: %s %s is bound (or declared), so no event can create it; drop its bind", ev.desc, k, p.ents[xf.ent].name)
				}
			}
		}
	}
}

func (p *program) runPass(assign []int, k int) {
	ps := &pass{p: p, assign: assign, grp: k, st: make([]string, len(p.ents)), attrs: make([]map[string]string, len(p.ents)),
		count: map[int]int{}, changes: make([][]change, len(p.ents))}
	ps.desc = p.describeAssign(assign, -1)
	ps.vf = &variantFacts{desc: ps.desc}
	p.variantsSeen = append(p.variantsSeen, ps.vf)
	for _, x := range p.ents {
		ps.st[x.id] = x.state
		ps.attrs[x.id] = map[string]string{}
		for a, v := range x.attrs {
			ps.attrs[x.id][a] = v
		}
		for a, id := range x.attrAtom {
			ps.attrs[x.id][a] = p.atoms[id].domain[assign[id]]
		}
	}
	// starting counts for counted limits
	for _, x := range p.ents {
		if x.typ.Limit == nil || x.parent < 0 {
			continue
		}
		if x.bound && slices.Contains(x.typ.Limit.In, x.state) {
			ps.count[x.parent]++
		}
	}
	for _, x := range p.ents {
		for _, t := range p.c.v.types {
			if t.Parent != x.typ.name || t.Limit == nil {
				continue
			}
			n := t.Limit.InitialDefault
			if t.Limit.InitialKey != "" && x.bound {
				for _, b := range x.sym.ent.Bind {
					if b.Key == t.Limit.InitialKey {
						if _, hi, err := intRange(b.Val.Value); err == nil {
							n = hi
						}
					}
				}
			}
			ps.count[x.id] += n
		}
	}
	for _, id := range p.order {
		ps.step(p.evs[id])
	}
}

func (ps *pass) eval(e *cexpr) bool {
	switch e.op {
	case 'k':
		return e.k
	case 'a':
		return ps.p.atoms[e.atom].domain[ps.assign[e.atom]] == e.val
	case 'r':
		return ps.attrs[e.ent][e.attr] == e.val
	case '!':
		return !ps.eval(e.sub[0])
	case '&':
		for _, s := range e.sub {
			if !ps.eval(s) {
				return false
			}
		}
		return true
	case '|':
		for _, s := range e.sub {
			if ps.eval(s) {
				return true
			}
		}
		return false
	}
	return false
}

func (ps *pass) fieldEnt(xf *xField) int {
	if xf.atom >= 0 && len(xf.eopts) > 0 {
		return xf.eopts[ps.assign[xf.atom]%len(xf.eopts)]
	}
	return xf.ent
}

func (ps *pass) fieldVal(xf *xField) string {
	if xf.atom >= 0 && len(xf.vopts) > 0 {
		return xf.vopts[ps.assign[xf.atom]%len(xf.vopts)]
	}
	return xf.val
}

func (ps *pass) field(ev *xEvent, key string) *xField {
	for i := range ev.fields {
		if ev.fields[i].key == key {
			return &ev.fields[i]
		}
	}
	return nil
}

// matches reports whether an event's field values meet a rule's when.
func (ps *pass) matches(ev *xEvent, when map[string][]string) bool {
	for k, vals := range when {
		f := ps.field(ev, k)
		if f == nil || !slices.Contains(vals, ps.fieldVal(f)) {
			return false
		}
	}
	return true
}

type signer struct {
	id    int
	role  string
	state string // effective state at the event
}

func (ps *pass) errf(id string, ev *xEvent, at pos, format string, a ...any) {
	d := Diagnostic{ID: id, File: ev.file, Line: at.line, Col: at.col, Msg: fmt.Sprintf(format, a...)}
	if ps.desc != "" {
		d.Detail = append(d.Detail, ps.desc)
	}
	ps.p.c.ds.add(d)
}

func (ps *pass) step(ev *xEvent) {
	p, c := ps.p, ps.p.c
	for _, g := range ev.guard {
		if !ps.eval(g) {
			return
		}
	}
	a := ev.act
	f := &p.facts[ev.id]
	f.exists = true
	pos := ev.it.pos
	// the signers: the actor and the credential, in their state at this event
	var signers []signer
	for _, s := range []struct {
		id   int
		role string
	}{{ev.actor, "actor"}, {ev.ident, "identity"}, {ev.cred, ev.credKey}} {
		if s.id < 0 || p.ents[s.id].declared {
			continue
		}
		signers = append(signers, signer{s.id, s.role, ps.effective(ev, s.id)})
	}
	// what the state dictates
	required, reqWhy := "", ""
	var reqRow *Outcome
	var deadSigner *signer
	for i, s := range signers {
		x := p.ents[s.id]
		if slices.Contains(x.typ.Live, s.state) {
			if row := c.v.forcedOutcome(a, x.typ.name, s.state, x.kind); row != nil {
				required, reqRow, reqWhy = row.Result, row, "forced"
				deadSigner = &signers[i]
			}
			continue
		}
		deadSigner = &signers[i]
		reqRow = c.v.outcome(a, x.typ.name, s.state, x.kind)
		if reqRow != nil {
			required = reqRow.Result
		} else {
			required = "auth_rejected"
		}
		reqWhy = "dead"
		break
	}
	var limitParent = -1
	if required == "" {
		for key, cf := range a.Creates {
			t := c.v.types[cf.Type]
			xf := ps.field(ev, key)
			if t == nil || t.Limit == nil || xf == nil {
				continue
			}
			par := -1
			if id := ps.fieldEnt(xf); id >= 0 {
				par = p.ents[id].parent
			}
			if par >= 0 && ps.count[par] >= t.Limit.Max {
				required, reqWhy, limitParent = t.Limit.Result, "limit", par
			}
		}
	}
	denied := ""
	if required == "" {
		denied = ps.deniedBy(ev)
		if denied != "" {
			required, reqWhy = ps.deniedResult(a), "denied"
		}
	}
	// what the file declares
	declared := "success"
	exp := ev.it.Expect
	if exp != nil && exp.Result != "" {
		declared = exp.Result
	}
	results := c.v.results(a)
	if declared == "derived" {
		if !ps.derivable(ev, signers) {
			ps.errf(StateResult, ev, exp.ResultPos, "%s: expect: {result: derived}, but no schema rule (a counted limit, an attribute requirement or a credential's state) decides this action's result", ev.desc)
			return
		}
		declared = "success"
		if required != "" {
			declared = required
		}
	} else if !slices.Contains(results, declared) && exp != nil {
		ps.errf(StateResult, ev, exp.ResultPos, "%s: %s does not offer result %q; it offers %s", ev.desc, a.name, declared, strings.Join(results, ", "))
		return
	}
	// compare
	ok := ps.compare(ev, declared, required, reqWhy, reqRow, deadSigner, denied, limitParent)
	success := declared == "success"
	if ok && success {
		ps.existence(ev, signers)
		ps.transitionsAllowed(ev)
	}
	if ok {
		for _, s := range signers {
			ps.propagation(ev, s)
		}
	}
	// visibility, before the event's own effects
	vis, why := ps.visibility(ev, declared, reqRow)
	if vis {
		f.visible = true
		ps.vf.visibleEvents++
		if len(ev.it.Detections) > 0 {
			ps.vf.visibleDetects++
		}
	} else if f.hiddenWhy == "" {
		f.hiddenWhy = why
	}
	if v := ev.it.Visible; v != nil && *v != vis {
		reason := "it reaches the log"
		if !vis {
			reason = "it is hidden: " + why
		}
		ps.errf(StateVisible, ev, ev.it.VisiblePos, "%s: visible: %v, but %s", ev.desc, *v, reason)
	}
	if exp != nil && exp.Logged != nil && a.Logged != nil && a.Logged.Never != "" && *exp.Logged {
		ps.errf(StateVisible, ev, exp.LoggedPos, "%s: expect.logged: true, but %s is never logged (%s)", ev.desc, a.name, a.Logged.Never)
	}
	if success {
		ps.apply(ev)
	}
	_ = pos
}

// effective returns an entity's state at an event: its machine state, expired by time for a session, orphaned
// when its parent is gone, absent if never minted.
func (ps *pass) effective(ev *xEvent, id int) string {
	p := ps.p
	x := p.ents[id]
	st := ps.st[id]
	if lt := x.typ.Lifetime; lt != nil && slices.Contains(x.typ.Live, st) && x.mintEv >= 0 {
		lo, hi := p.diff(ev.at, p.expiresNode(x))
		switch {
		case lo >= 0:
			return lt.DeadState
		case hi >= 0:
			ps.errf(TimeSome, ev, ev.it.pos, "%s uses %s, minted with duration %s; for some draws the use falls after the expiry (the use minus the expiry lies in %s..%s). Move the use, or the expiry, so the order holds for every draw",
				ev.desc, x.name, ps.mintDuration(x), fmtDur(lo), fmtDur(hi))
		}
	}
	if slices.Contains(x.typ.Live, st) && x.parent >= 0 {
		par := p.ents[x.parent]
		if slices.Contains(par.typ.Terminal, ps.st[x.parent]) {
			return "orphaned"
		}
	}
	return st
}

// mintDuration prints the duration a session was minted with.
func (ps *pass) mintDuration(x *xEnt) string {
	if x.mintEv < 0 {
		return "unknown"
	}
	m := ps.p.evs[x.mintEv]
	if m.durLo == m.durHi {
		return fmtDur(m.durHi)
	}
	return fmtDur(m.durLo) + ".." + fmtDur(m.durHi)
}

func (ps *pass) deniedResult(a *Action) string {
	s := ps.p.c.v.schemas[a.provider]
	if s != nil && s.DeniedResult != "" {
		return s.DeniedResult
	}
	return "access_denied"
}

// deniedBy reports why a success is impossible by an attribute rule or a read-only permission set, or "".
func (ps *pass) deniedBy(ev *xEvent) string {
	p := ps.p
	a := ev.act
	for _, d := range a.DeniedWhen {
		hit := true
		var why []string
		for fk, conds := range d.Attr {
			xf := ps.field(ev, fk)
			if xf == nil {
				hit = false
				break
			}
			id := ps.fieldEnt(xf)
			if id < 0 {
				hit = false
				break
			}
			for attr, want := range conds {
				switch got := ps.attrs[id][attr]; got {
				case "":
					p.preconds = append(p.preconds, fmt.Sprintf("%s has %s != %s at %s", p.ents[id].name, attr, want, ev.desc))
					hit = false
				case want:
					why = append(why, fmt.Sprintf("%s has %s = %s", p.ents[id].name, attr, got))
				default:
					hit = false
				}
			}
		}
		for fk, vals := range d.Field {
			xf := ps.field(ev, fk)
			if xf == nil || !slices.Contains(vals, ps.fieldVal(xf)) {
				hit = false
			} else {
				why = append(why, fmt.Sprintf("%s is %s", fk, ps.fieldVal(xf)))
			}
		}
		if hit {
			return strings.Join(why, " and ")
		}
	}
	if a.Write && ev.actor >= 0 && p.ents[ev.actor].typ.name == "person" {
		if xf := ps.field(ev, "permission_set"); xf != nil {
			s := p.c.v.schemas[a.provider]
			if s != nil && s.Named["permission_set"] != nil && slices.Contains(s.Named["permission_set"].ReadOnly, ps.fieldVal(xf)) {
				return fmt.Sprintf("the person acts through the read-only permission set %s", ps.fieldVal(xf))
			}
		}
	}
	return ""
}

// derivable reports whether some schema rule could decide this event's result.
func (ps *pass) derivable(ev *xEvent, signers []signer) bool {
	p := ps.p
	a := ev.act
	if len(a.DeniedWhen) > 0 {
		return true
	}
	for _, cf := range a.Creates {
		if t := p.c.v.types[cf.Type]; t != nil && t.Limit != nil {
			return true
		}
	}
	for _, s := range signers {
		x := p.ents[s.id]
		if x.typ.Lifetime != nil || x.created {
			return true
		}
		for _, id := range p.touchers[s.id] {
			if slices.Contains(p.changedBy(p.evs[id]), s.id) {
				return true
			}
		}
	}
	return false
}

func (ps *pass) compare(ev *xEvent, declared, required, why string, row *Outcome, dead *signer, denied string, limitParent int) bool {
	p := ps.p
	c := p.c
	exp := ev.it.Expect
	rp := ev.it.pos
	if exp != nil {
		rp = exp.ResultPos
	}
	resDef := c.v.resultDef(ev.act, declared)
	switch why {
	case "dead":
		x := p.ents[dead.id]
		if declared == "success" {
			id, what := StateCredential, "is not live"
			switch {
			case dead.state == absentState:
				id, what = StateCreate, "does not exist yet: no earlier event creates it"
			case x.typ.Lifetime != nil && dead.state == x.typ.Lifetime.DeadState:
				id, what = StateExpiry, "has expired: it was minted with duration "+ps.mintDuration(x)
			case dead.state == "orphaned" && x.typ.Lifetime != nil:
				id, what = StateParent, "has lost its parent "+p.ents[x.parent].name
			case dead.state == "orphaned":
				what = "belongs to " + p.ents[x.parent].name + ", which is gone"
			}
			d := Diagnostic{ID: id, File: ev.file, Line: ev.it.line, Col: ev.it.col,
				Msg: fmt.Sprintf("%s %s %s at this event", dead.role, x.name, what)}
			d.Detail = append(d.Detail, fmt.Sprintf("%s signs with %s %s, state then: %s%s.", ev.desc, x.typ.name, x.name, dead.state, ps.lastChangeText(dead.id)))
			if ps.desc != "" {
				d.Detail = append(d.Detail, ps.desc)
			}
			d.Detail = append(d.Detail, "A success is impossible here. Declare the failure:", fmt.Sprintf("    expect: {result: %s}", required))
			if row != nil {
				d.Detail = append(d.Detail, fmt.Sprintf("Outcome table: %s / %s / %s = %s, logged %v (%s).", x.typ.name, dead.state, ev.act.family, orDash(row.Error), row.Logged, row.Evidence))
			}
			if dead.state == absentState && x.created && x.sym.ent != nil {
				d.Detail = append(d.Detail, "If the creating event failed or is conditional, guard this event with the same condition.")
			}
			c.ds.add(d)
			return false
		}
		if resDef != nil && !resDef.Dead {
			ps.errf(StateOutcome, ev, rp, "%s: %s %s is %s, so the call ends in %s, not %s", ev.desc, dead.role, x.name, dead.state, required, declared)
			return false
		}
		if row == nil {
			ps.errf(StateOutcome, ev, rp, "%s: no outcome row for a %s that is %s on %s; the result cannot be declared", ev.desc, x.typ.name, dead.state, ev.act.family)
			return false
		}
		if declared != row.Result {
			ps.errf(StateOutcome, ev, rp, "%s: %s %s is %s, and the outcome table says %s, not %s", ev.desc, dead.role, x.name, dead.state, row.Result, declared)
			return false
		}
		return ps.checkRow(ev, row)
	case "forced":
		x := p.ents[dead.id]
		if declared == "success" {
			ps.errf(StateParent, ev, ev.it.pos, "%s: a %s session of kind %s always gets %s on %s (outcome table, %s); declare expect: {result: %s}", ev.desc, x.typ.name, x.kind, row.Result, ev.act.family, row.Evidence, row.Result)
			return false
		}
		if declared != row.Result {
			ps.errf(StateOutcome, ev, rp, "%s: the outcome table says %s here, not %s", ev.desc, row.Result, declared)
			return false
		}
		return ps.checkRow(ev, row)
	}
	if resDef != nil && resDef.Dead {
		who := "the signer"
		if ev.cred >= 0 {
			who = p.ents[ev.cred].name
		} else if ev.actor >= 0 {
			who = p.ents[ev.actor].name
		}
		ps.errf(StateLive, ev, rp, "%s declares %s, but %s is live at this event%s", ev.desc, declared, who, ps.lastChangeText(max(ev.cred, ev.actor)))
		return false
	}
	switch why {
	case "limit":
		if declared == "success" {
			ps.errf(StateLimit, ev, ev.it.pos, "%s: %s already holds the most children the schema allows; this creation gets %s. Declare expect: {result: %s} or expect: {result: derived}", ev.desc, p.ents[limitParent].name, required, required)
			return false
		}
	case "denied":
		if declared == "success" {
			ps.errf(StateAttr, ev, ev.it.pos, "%s cannot succeed: %s. Declare expect: {result: %s}, or clear the attribute with an earlier event", ev.desc, denied, required)
			return false
		}
	}
	if declared == "limit_exceeded" && why != "limit" {
		ps.errf(StateLimit, ev, rp, "%s declares limit_exceeded, but the count is under the limit here", ev.desc)
		return false
	}
	if exp != nil && exp.Logged != nil && resDef != nil && (ev.act.Logged == nil || ev.act.Logged.Never == "") && *exp.Logged != resDef.Logged {
		ps.errf(StateOutcome, ev, exp.LoggedPos, "%s: expect.logged: %v, but a %s result is logged: %v", ev.desc, *exp.Logged, declared, resDef.Logged)
		return false
	}
	if resDef != nil && resDef.Evidence == "assumed" {
		ps.p.assumed = append(ps.p.assumed, assumedUse{ev: ev, what: declared + " on " + ev.act.name})
		c.notef(StateEvidence, ev.file, rp, "%s relies on an Assumed result (%s); it runs only when the configuration sets identities.lifecycle.allow_unverified_outcomes", "event "+strconv.Quote(ev.it.ID), declared)
	}
	return true
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// checkRow checks a declared error and logged flag against an outcome row, and notes an Assumed row.
func (ps *pass) checkRow(ev *xEvent, row *Outcome) bool {
	exp := ev.it.Expect
	if exp == nil {
		return true
	}
	if exp.Logged != nil && *exp.Logged != row.Logged {
		ps.errf(StateOutcome, ev, exp.LoggedPos, "%s: expect.logged: %v, but the outcome table says logged: %v (%s)", ev.desc, *exp.Logged, row.Logged, row.Evidence)
		return false
	}
	if exp.Error != "" && row.Error != "" && exp.Error != row.Error {
		ps.errf(StateOutcome, ev, exp.pos, "%s: expect.error: %s, but the outcome table says %s", ev.desc, exp.Error, row.Error)
		return false
	}
	if row.Evidence == "assumed" {
		ps.p.assumed = append(ps.p.assumed, assumedUse{ev: ev, what: fmt.Sprintf("%s on %s (%s)", row.Result, ev.act.family, row.Source)})
		ps.p.c.notef(StateEvidence, ev.file, exp.ResultPos, "%s relies on an Assumed outcome row: %s / %s / %s (%s); it runs only when the configuration sets identities.lifecycle.allow_unverified_outcomes", "event "+strconv.Quote(ev.it.ID), row.Credential, strings.Join(row.State, ","), ev.act.family, row.Source)
	}
	return true
}

func (ps *pass) lastChangeText(id int) string {
	if id < 0 || len(ps.changes[id]) == 0 {
		return ""
	}
	ch := ps.changes[id][len(ps.changes[id])-1]
	ev := ps.p.evs[ch.ev]
	return fmt.Sprintf(", by %s (line %d)", ev.desc, ev.it.line)
}

// existence checks the entities a successful event names: created before use, not used after delete, and a
// created entity not created twice.
func (ps *pass) existence(ev *xEvent, signers []signer) {
	p := ps.p
	a := ev.act
	for _, s := range signers {
		if ps.st[s.id] == absentState {
			ps.errf(StateCreate, ev, ev.it.pos, "%s: %s %s does not exist yet: no earlier event creates it", ev.desc, s.role, p.ents[s.id].name)
		}
	}
	for i := range ev.fields {
		xf := &ev.fields[i]
		id := ps.fieldEnt(xf)
		if id < 0 {
			continue
		}
		x := p.ents[id]
		st := ps.st[id]
		if a.Creates[xf.key] != nil {
			if st != absentState {
				ps.errf(StateDeleted, ev, at(xf.n), "%s creates %s, which already exists (state %s%s)", ev.desc, x.name, st, ps.lastChangeText(id))
			}
			continue
		}
		switch {
		case st == absentState:
			ps.errf(StateCreate, ev, at(xf.n), "%s uses %s %s before it exists: no earlier event creates it", ev.desc, xf.key, x.name)
		case slices.Contains(x.typ.Terminal, st):
			ps.errf(StateDeleted, ev, at(xf.n), "%s uses %s %s after it was deleted%s", ev.desc, xf.key, x.name, ps.lastChangeText(id))
		}
	}
}

// transitionsAllowed checks that a successful event moves each entity only from a state its action leaves: an
// Okta user is deleted only once deactivated, a session ends once, a person leaves once. Absent and deleted
// entities are reported by existence.
func (ps *pass) transitionsAllowed(ev *xEvent) {
	p := ps.p
	for _, t := range ev.act.Transitions {
		if !ps.matches(ev, t.When) {
			continue
		}
		xf := ps.field(ev, t.Entity)
		if xf == nil {
			continue
		}
		id := ps.fieldEnt(xf)
		if id < 0 {
			continue
		}
		x := p.ents[id]
		st := ps.st[id]
		if st == absentState || slices.Contains(x.typ.Terminal, st) || slices.Contains(t.From, st) {
			continue
		}
		ps.errf(StateDeleted, ev, at(xf.n), "%s: %s %s is %s%s, and %s moves it only from %s",
			ev.desc, t.Entity, x.name, st, ps.lastChangeText(id), ev.act.name, strings.Join(t.From, " or "))
	}
}

// propagation checks the schema's propagation gaps: a use of a credential soon after it changed (S-STATE-010).
func (ps *pass) propagation(ev *xEvent, s signer) {
	p := ps.p
	x := p.ents[s.id]
	sch := p.c.v.schemas[x.typ.provider]
	if sch == nil {
		return
	}
	for _, g := range sch.Gaps {
		if !g.Propagation || g.Entity != x.typ.name || g.Before != "use" {
			continue
		}
		for _, ch := range ps.changes[s.id] {
			if !slices.Contains(g.After, ch.kind) {
				continue
			}
			gap := int64(g.Seconds * float64(usSecond))
			lo, hi := p.diff(ev.at, p.evs[ch.ev].at)
			p.scaleReq(lo, gap)
			if lo >= gap {
				continue
			}
			when := "for some draws"
			if hi < gap {
				when = "for every draw"
			}
			ps.errf(StatePropagate, ev, ev.it.pos, "%s uses %s %s..%s after %s (%s); the schema needs %s for the change to propagate (%s), and this fails %s",
				ev.desc, x.name, fmtDur(lo), fmtDur(hi), p.evs[ch.ev].desc, ch.kind, fmtDur(gap), g.Evidence, when)
			return
		}
	}
}

// visibility decides whether an event reaches the log, and why not.
func (ps *pass) visibility(ev *xEvent, declared string, row *Outcome) (bool, string) {
	p := ps.p
	a := ev.act
	if a.Logged != nil && a.Logged.Never != "" {
		return false, a.Logged.Never
	}
	if row != nil && row.Result == declared && !row.Logged {
		return false, "auth_rejected"
	}
	if rd := p.c.v.resultDef(a, declared); rd != nil && !rd.Logged && !rd.Dead {
		return false, "not logged"
	}
	sch := p.c.v.schemas[a.provider]
	if sch == nil {
		return true, ""
	}
	for _, rule := range sch.Visibility {
		for _, x := range p.ents {
			if x.typ.name != rule.Entity || slices.Contains(p.touchers[x.id], ev.id) {
				continue
			}
			if rule.Covers == "account" && x.account != ev.account {
				continue
			}
			if slices.Contains(rule.HiddenIn, ps.st[x.id]) {
				return false, fmt.Sprintf("%s (%s is %s)", rule.Reason, x.name, ps.st[x.id])
			}
		}
	}
	return true, ""
}

// apply makes a successful event's effects: creations, transitions, attribute changes and counts.
func (ps *pass) apply(ev *xEvent) {
	p := ps.p
	a := ev.act
	for key, cf := range a.Creates {
		xf := ps.field(ev, key)
		if xf == nil {
			continue
		}
		id := ps.fieldEnt(xf)
		if id < 0 {
			continue
		}
		x := p.ents[id]
		ps.st[id] = cf.State
		ps.changes[id] = append(ps.changes[id], change{ev.id, "created"})
		if x.typ.Limit != nil && x.parent >= 0 && slices.Contains(x.typ.Limit.In, cf.State) {
			ps.count[x.parent]++
		}
	}
	for _, t := range a.Transitions {
		if !ps.matches(ev, t.When) {
			continue
		}
		xf := ps.field(ev, t.Entity)
		if xf == nil {
			continue
		}
		id := ps.fieldEnt(xf)
		if id < 0 {
			continue
		}
		x := p.ents[id]
		from := ps.st[id]
		if from == absentState || slices.Contains(x.typ.Terminal, from) {
			continue
		}
		kind := t.To
		if slices.Contains(x.typ.Live, t.To) && !slices.Contains(x.typ.Live, from) {
			kind = "reenabled"
		}
		if from != t.To {
			ps.changes[id] = append(ps.changes[id], change{ev.id, kind})
		}
		if x.typ.Limit != nil && x.parent >= 0 {
			was, is := slices.Contains(x.typ.Limit.In, from), slices.Contains(x.typ.Limit.In, t.To)
			if was && !is {
				ps.count[x.parent]--
			} else if !was && is {
				ps.count[x.parent]++
			}
		}
		ps.st[id] = t.To
	}
	ps.applySets(ev)
}

// applySets writes the attribute values an event's action sets.
func (ps *pass) applySets(ev *xEvent) {
	for _, s := range ev.act.Sets {
		if !ps.matches(ev, s.When) {
			continue
		}
		xf := ps.field(ev, s.Entity)
		if xf == nil {
			continue
		}
		id := ps.fieldEnt(xf)
		if id < 0 {
			continue
		}
		v := s.Value
		if k, ok := strings.CutPrefix(v, "$"); ok {
			if vf := ps.field(ev, k); vf != nil {
				v = ps.fieldVal(vf)
			}
		}
		ps.attrs[id][s.Attr] = v
	}
}

// assumedUse is an event that relies on an Assumed outcome row or result: a note statically, and an error at plan
// time unless the configuration allows unverified outcomes.
type assumedUse struct {
	ev   *xEvent
	what string
}

func itoa(n int) string { return strconv.Itoa(n) }

var _ = itoa
