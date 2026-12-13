package scenario

import (
	"regexp"
	"strings"
)

// classDetections says, per label class, whether detections are required (true) or forbidden (false).
var classDetections = map[string]bool{
	"attack": true, "misconfiguration": true, "notable_change": true,
	"attribution_case": false, "benign_control": false,
}

var (
	attackIDRe  = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	stratusIDRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*\.[a-z]+(-[a-z]+)*\.[a-z0-9]+(-[a-z0-9]+)*$`)
)

// metaStatic runs the metadata checks that need no variant (design 5.3).
func (c *checker) metaStatic(f *File) {
	if strings.TrimSpace(f.Summary) == "" {
		p := f.SummaryPos
		if p.line == 0 {
			p = f.top
		}
		c.errf(MetaSummary, f.Path, p, "summary: missing; say in a sentence or two what happens")
	}
	l := f.Labels
	if l == nil || l.Class == "" {
		p := f.top
		if l != nil {
			p = l.pos
		}
		c.errf(MetaSummary, f.Path, p, "labels.class: missing; use one of attack, misconfiguration, notable_change, attribution_case, benign_control")
		return
	}
	need, ok := classDetections[l.Class]
	if !ok {
		c.errf(MetaSummary, f.Path, l.ClassPos, "labels.class %q is not in the label vocabulary: attack, misconfiguration, notable_change, attribution_case, benign_control", l.Class)
		return
	}
	declared := map[string]bool{}
	for _, d := range l.Detections {
		declared[d.Name] = true
	}
	used := map[string]bool{}
	actions := map[string]bool{}
	anyDetection := len(l.Detections) > 0
	for _, e := range c.events {
		actions[e.it.Do] = true
		for _, d := range e.it.Detections {
			anyDetection = true
			used[d.Name] = true
			if !declared[d.Name] {
				c.errf(MetaDetections, e.sc.file, d.pos, "event %s carries detection %q, which labels.detections does not declare", e.it.ID, d.Name)
			}
		}
	}
	for _, d := range l.Detections {
		if !used[d.Name] && need {
			c.errf(MetaDetections, f.Path, d.pos, "detection %q is declared but no event carries it", d.Name)
		}
	}
	for _, a := range l.Anchors {
		if !declared[a.Detection.Name] {
			c.errf(MetaAnchor, f.Path, a.Detection.pos, "anchors names detection %q, which labels.detections does not declare", a.Detection.Name)
		}
		for _, act := range a.Actions {
			if !actions[act.Name] {
				c.errf(MetaAnchor, f.Path, act.pos, "anchor %q names action %s, which no event in the file uses", a.Detection.Name, act.Name)
			}
		}
	}
	if !need && anyDetection {
		c.errf(MetaClass, f.Path, l.ClassPos, "class %s forbids detections; a %s is scored as nothing to find", l.Class, l.Class)
	}
	if l.Attack != "" && !attackIDRe.MatchString(l.Attack) {
		c.errf(MetaClass, f.Path, l.AttackPos, "technique.attack %q is not an ATT&CK id such as T1078 or T1078.004", l.Attack)
	}
	if l.Stratus != "" && !stratusIDRe.MatchString(l.Stratus) {
		c.errf(MetaClass, f.Path, l.StratusPos, "technique.stratus %q is not a Stratus Red Team id such as aws.defense-evasion.cloudtrail-stop", l.Stratus)
	}
	if len(f.Schema) > 1 && len(l.Person) == 0 {
		c.errf(MetaClass, f.Path, l.pos, "the file spans providers, so labels.person must name the person who links them")
	}
	if l.VisibilityGap && !need {
		c.errf(MetaClass, f.Path, l.pos, "visibility_gap applies only to the classes that need detections")
	}
}

// metaVariants runs the metadata checks that need the variants: whether events exist and are visible.
func (c *checker) metaVariants(f *File, progs []*program) {
	l := f.Labels
	if l == nil {
		return
	}
	need := classDetections[l.Class]
	type agg struct {
		exists, visible bool
		why             string
		ev              *xEvent
	}
	byItem := map[*Item]*agg{}
	var order []*Item
	for _, p := range progs {
		for _, ev := range p.evs {
			fa := p.facts[ev.id]
			a := byItem[ev.it]
			if a == nil {
				a = &agg{ev: ev}
				byItem[ev.it] = a
				order = append(order, ev.it)
			}
			a.exists = a.exists || fa.exists
			a.visible = a.visible || fa.visible
			if a.why == "" {
				a.why = fa.hiddenWhy
			}
		}
	}
	detUsed := map[string]bool{}
	visibleActions := map[string]bool{}
	anyVisible, anyVisibleDetection := false, false
	for _, it := range order {
		a := byItem[it]
		if a.visible {
			anyVisible = true
			visibleActions[it.Do] = true
		}
		for _, d := range it.Detections {
			if a.exists {
				detUsed[d.Name] = true
			}
		}
		if len(it.Detections) == 0 || !a.exists {
			continue
		}
		if !a.visible {
			c.errf(MetaVisible, a.ev.file, it.Detections[0].pos, "%s carries a detection but never reaches the log (%s); a NoEvent label never carries one", a.ev.desc, a.why)
			continue
		}
		anyVisibleDetection = true
	}
	for _, d := range l.Detections {
		if need && !detUsed[d.Name] {
			c.errf(MetaDetections, f.Path, d.pos, "detection %q is carried only by events that exist in no variant", d.Name)
		}
	}
	for _, an := range l.Anchors {
		for _, act := range an.Actions {
			if !visibleActions[act.Name] {
				c.errf(MetaAnchor, f.Path, act.pos, "anchor %q names %s, but no visible event uses it in any variant", an.Detection.Name, act.Name)
			}
		}
	}
	if !need {
		return
	}
	switch {
	case l.VisibilityGap && anyVisible:
		c.errf(MetaClass, f.Path, l.pos, "visibility_gap: true, but some variant has a visible event that could carry a detection")
	case !l.VisibilityGap && !anyVisibleDetection && !anyVisible:
		c.errf(MetaClass, f.Path, l.ClassPos, "class %s needs a detection, and nothing in the file can be seen; say so with labels.visibility_gap: true", l.Class)
	case !l.VisibilityGap && !anyVisibleDetection && len(l.Detections) == 0:
		c.errf(MetaClass, f.Path, l.ClassPos, "class %s needs at least one detection on a visible event; an attack that is visible but unlabelled is scored as nothing", l.Class)
	}
	// note each variant of an attack with no detectable step: honest visibility gaps
	seen := map[string]bool{}
	for _, p := range progs {
		for _, vf := range p.variantsSeen {
			if vf.visibleDetects == 0 && !seen[vf.desc] && !l.VisibilityGap {
				seen[vf.desc] = true
				desc := vf.desc
				if desc == "" {
					desc = "the only variant"
				}
				if p.label != "" {
					desc += " (" + p.label + ")"
				}
				c.notef(MetaClass, f.Path, l.ClassPos, "visibility-gap variant, no detectable step: %s", desc)
			}
		}
	}
}
