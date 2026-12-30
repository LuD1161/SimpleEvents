"""Score SIEM engine alerts against the generator's labels. Standard library only; run with `python3 -I`.

    python3 -I score.py --truth truth.jsonl --scenarios scenarios.txt [--events events.jsonl] \
        --run NAME=DIR [--run NAME=DIR ...] [--headline NAME] [--meta meta.json] [--json OUT.json] [--md OUT.md] \
        [--scoring scoring.json]

Inputs
  truth.jsonl     `generate --labels` output: one label per event (event_id, source, scenario, incident, detections),
                  joined on event_id. "No event" labels (event_id null, scenario no_event: a change that left no
                  audit record, see docs/scoring.md) have no event to alert on; they are skipped and counted apart.
  scenarios.txt   `simple-events scenarios` output. Current releases print a table: a header row (SCENARIO, CLASS,
                  SOURCE, DETECTION IDS), then per scenario its name, class, source and comma-separated detection
                  ids ("-" for none), with the summary on indented lines below. Older releases printed one line per
                  scenario: name, class, source, description, and the detections in [brackets]. A scenario that
                  lists detections should raise an alert; the others are attribution-only (benign) scenarios.
                  The detection denominator is the set of scenarios that both list detections and occur in
                  truth.jsonl. The class (attack, misconfiguration, notable_change, ...) and the source
                  give the two breakdowns of the catches.
  events.jsonl    optional; needed only for the per-day figures (time window, and grouping by actor and day).
  DIR             an engine output directory: alerts.jsonl, and optionally engine.json (versions, commands).
                  alerts.jsonl has one line per (alert, event): {"alert", "rule", "level", "event_id"}. Lines that
                  share an "alert" value and a rule are one alert (a correlation covering several events); lines
                  that share an "alert" value but name different rules are one alert per rule. One alert with two
                  levels is an error. Without "alert", every line is its own alert.
  scoring.json    default: next to this file. generic_rules: per scenario, rule titles that match the API call
                  whatever its content; a scenario caught only by them is counted as caught, and not as "caught
                  for the specific behaviour". neutral_labels: label markers of events that are neither TP nor FP.

Definitions (all computed on distinct event ids; the generator emits a few exact duplicate records on purpose, and
they share an id)
  baseline event       an event labelled scenario "baseline" (ordinary activity, no scenario).
  neutral event        an event whose label matches a neutral_labels marker in scoring.json. It is left out of
                       every count: an alert on it is neither a true nor a false positive, and an alert on neutral
                       events only is counted apart as a neutral alert.
  detection scenario   a planted scenario that should raise a detection; caught when any alert touches any of its
                       events. An incident is one planted occurrence of a scenario. "On labelled event" is the
                       stricter count: an alert touched an event that carries the scenario's detection label.
  benign scenario      a planted scenario that should not raise a detection (attribution-only); "benign alerted"
                       counts those with any alert.
  FP events            distinct baseline events touched by any alert.
  FP alerts            alerts whose events are all baseline.
  TP alert             an alert that touches at least one event of a detection scenario.
  precision            TP alerts / all alerts at that level (alerts on benign scenarios count against it).
  grouped              baseline FP alerts collapsed to distinct (rule, actor, day), the way a SOC queue groups them.
Cumulative tables count alerts at or above a minimum level; the per-level table counts each level on its own.
"""
import argparse
import collections
import datetime
import json
import math
import os
import re
import sys

LEVELS = ["informational", "low", "medium", "high", "critical"]
LEVEL_ALIAS = {"info": "informational", "informational": "informational", "low": "low", "medium": "medium",
               "high": "high", "critical": "critical"}
# Scenario classes, as `simple-events scenarios` and the labels' class field name them. The first three expect
# detections and are reported apart in the class breakdown.
CLASSES = ["attack", "misconfiguration", "notable_change", "attribution_case", "benign_control"]
DEFAULT_SCORING = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scoring.json")


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def parse_scenarios(path):
    """name -> {"class", "source", "detections"} from `simple-events scenarios` output.

    The table form (a header row starting SCENARIO CLASS SOURCE) has per scenario: name, class ("-" when unset),
    source, then the detection ids separated by commas, or "-"; indented lines below a row are its summary.
    The older line form is: name, class, source, description, then the detections in [brackets] when there are
    any; an output of that form without the class column (the second column is then a source, which has a dot)
    gives class None.
    """
    out = {}
    table = False
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = ANSI.sub("", line)
            parts = line.split()
            if parts[:3] == ["SCENARIO", "CLASS", "SOURCE"]:
                table = True
                continue
            if table:
                if not parts or line[0].isspace():
                    continue  # a summary line of the row above
                if len(parts) < 4:
                    sys.exit(f"score.py: {path}: a scenario row needs name, class, source and detection ids: "
                             f"{line.strip()!r}")
                if parts[1] not in CLASSES and parts[1] != "-":
                    sys.exit(f"score.py: {path}: unknown scenario class {parts[1]!r} on {parts[0]!r}")
                dets = [d.strip() for d in " ".join(parts[3:]).split(",") if d.strip() and d.strip() != "-"]
                out[parts[0]] = {"class": None if parts[1] == "-" else parts[1], "source": parts[2],
                                 "detections": dets}
                continue
            if len(parts) < 2:
                continue
            m = re.search(r"\[([A-Za-z0-9_, ]+)\]\s*$", line)
            dets = [d.strip() for d in m.group(1).split(",") if d.strip()] if m else []
            if parts[1] in CLASSES and len(parts) >= 3:
                cls, src = parts[1], parts[2]
            elif "." in parts[1]:
                cls, src = None, parts[1]
            else:
                sys.exit(f"score.py: {path}: unknown scenario class {parts[1]!r} on {parts[0]!r}")
            out[parts[0]] = {"class": cls, "source": src, "detections": dets}
    return out


def load_scoring(path):
    """generic_rules {scenario: set of rule titles} and neutral_labels [(field, set of values)] from scoring.json."""
    if not path:
        return {}, []
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    generic = {s: set(rules) for s, rules in (doc.get("generic_rules") or {}).items()}
    neutral = []
    for m in doc.get("neutral_labels") or []:
        if not m.get("field") or not m.get("values"):
            sys.exit(f"score.py: {path}: a neutral_labels entry needs field and values: {m!r}")
        neutral.append((m["field"], set(m["values"])))
    return generic, neutral


def is_neutral(label, markers):
    for field, values in markers:
        v = label.get(field)
        if v in (None, "", [], False):
            continue
        if "*" in values or (isinstance(v, str) and v in values):
            return True
    return False


def event_time(e):
    if "eventTime" in e:
        return e["eventTime"]
    if "timestamp" in e and "insertId" in e:
        return e["timestamp"]
    if "published" in e:
        return e["published"]
    if "@timestamp" in e:
        ts = e["@timestamp"]
        if isinstance(ts, (int, float)):
            # The GitHub audit log API gives @timestamp as integer milliseconds since the epoch.
            ts = datetime.datetime.fromtimestamp(ts / 1000, datetime.timezone.utc).isoformat()
        return ts
    if isinstance(e.get("id"), dict):
        return e["id"].get("time")
    return None


def event_actor(e):
    ui = e.get("userIdentity")
    if isinstance(ui, dict) and ui.get("arn"):
        return ui["arn"]
    a = e.get("actor")
    if isinstance(a, dict):
        return a.get("alternateId") or a.get("email") or json.dumps(a, sort_keys=True)
    if a:
        return a
    pp = e.get("protoPayload") or {}
    return (pp.get("authenticationInfo") or {}).get("principalEmail")


def parse_ts(s):
    """An ISO 8601 time, or a digit-only epoch time: seconds, or milliseconds when above 1e12."""
    s = str(s)
    if s.isdigit():
        v = int(s)
        secs = v / 1000 if v > 10**12 else v
        return datetime.datetime.fromtimestamp(secs, datetime.timezone.utc)
    s = s.replace("Z", "+00:00")
    return datetime.datetime.fromisoformat(s)


class Truth:
    def __init__(self, truth_path, scen_path, events_path, generic=None, neutral_markers=()):
        self.labels = {}
        self.dupes = 0
        self.order = {}
        # A "no event" label (event_id null, scenario "no_event") records a change that left no audit record:
        # nothing to join to an event or to alert on, so it is skipped here and only counted.
        truth = []
        self.no_event = 0
        for n, t in enumerate(load_jsonl(truth_path), 1):
            if t.get("event_id") is not None:
                truth.append(t)
            elif t.get("scenario") == "no_event":
                self.no_event += 1
            else:
                sys.exit(f"score.py: {truth_path}: label {n} has no event_id and is not a no-event label "
                         f"(scenario {t.get('scenario')!r}); score a run generated without --poison")
        for i, t in enumerate(truth, 1):
            if t["event_id"] in self.labels:
                self.dupes += 1
                continue
            self.labels[t["event_id"]] = t
            self.order[t["event_id"]] = i
        self.generic = generic or {}
        self.neutral = {e for e, t in self.labels.items() if is_neutral(t, neutral_markers)}
        scored = [t for e, t in self.labels.items() if e not in self.neutral]
        self.scen_meta = parse_scenarios(scen_path)
        present = {t["scenario"] for t in scored if t["scenario"] != "baseline"}
        self.det = {s for s in present if s in self.scen_meta and self.scen_meta[s]["detections"]}
        self.det_by_labels = {t["scenario"] for t in scored if t["detections"]}
        self.benign = present - self.det
        self.unlisted = sorted(present - set(self.scen_meta))
        self.not_generated = sorted(s for s, m in self.scen_meta.items() if m["detections"] and s not in present)
        self.incidents = {t["incident"] for t in scored if t["scenario"] in self.det}
        self.inc_by_scen = collections.defaultdict(set)
        label_class = {}
        for t in scored:
            if t["scenario"] in self.det:
                self.inc_by_scen[t["scenario"]].add(t["incident"])
            if t.get("class"):
                label_class.setdefault(t["scenario"], t["class"])
        # The class of each scenario: from `simple-events scenarios`, else from the labels' class field.
        self.cls = {s: (self.scen_meta.get(s) or {}).get("class") or label_class.get(s) or "unknown" for s in present}
        self.n_baseline = sum(1 for t in scored if t["scenario"] == "baseline")
        self.n_events = len(self.labels) + self.dupes
        self.actor = {}
        self.day = {}
        self.days = None
        if events_path:
            ids = list(self.order)
            times = []
            with open(events_path, encoding="utf-8") as f:
                lines = [l for l in f if l.strip()]
            if len(lines) != self.n_events:
                sys.exit(f"score.py: {events_path} has {len(lines)} events, truth has {self.n_events}")
            seen = set()
            truth_ids = [t["event_id"] for t in truth]
            for eid, line in zip(truth_ids, lines):
                if eid in seen:
                    continue
                seen.add(eid)
                e = json.loads(line)
                ts = event_time(e)
                if ts:
                    self.day[eid] = str(ts)[:10]
                    times.append(parse_ts(ts))
                attr = (self.labels[eid].get("attribution") or {}).get("value")
                self.actor[eid] = attr or str(event_actor(e))[:80]
            del ids
            if times:
                self.days = max(1, round((max(times) - min(times)).total_seconds() / 86400))


def load_alerts(path):
    """Alerts from alerts.jsonl: lines sharing an alert id and a rule are one alert. Two rules under one alert id are
    two alerts, each with its own level; one alert (same id, same rule) with two levels is an error, since it cannot
    be placed in one level row."""
    alerts = collections.OrderedDict()
    for n, a in enumerate(load_jsonl(path), 1):
        lv = LEVEL_ALIAS.get(str(a.get("level", "")).lower())
        if lv is None:
            sys.exit(f"score.py: {path}:{n}: unknown level {a.get('level')!r}")
        key = (a.get("alert", f"line-{n}"), a["rule"])
        rec = alerts.setdefault(key, {"rule": a["rule"], "level": lv, "events": [], "line": n})
        if rec["level"] != lv:
            sys.exit(f"score.py: {path}:{n}: alert {key[0]!r} of rule {a['rule']!r} has level {lv!r} here and "
                     f"{rec['level']!r} on line {rec['line']}; one alert has one level")
        if a["event_id"] not in rec["events"]:
            rec["events"].append(a["event_id"])
    return [{k: v for k, v in r.items() if k != "line"} for r in alerts.values()]


def score_run(T, alerts):
    unknown = sorted({e for a in alerts for e in a["events"] if e not in T.labels})
    known = [dict(a, events=[e for e in a["events"] if e in T.labels]) for a in alerts]
    known = [a for a in known if a["events"]]
    # Neutral events are neither TP nor FP: drop them from each alert, and set apart the alerts left with none.
    neutral_alerts = sum(1 for a in known if all(e in T.neutral for e in a["events"]))
    neutral_events = len({e for a in known for e in a["events"] if e in T.neutral})
    known = [dict(a, events=[e for e in a["events"] if e not in T.neutral]) for a in known]
    known = [a for a in known if a["events"]]

    def kind(a):
        scen = [T.labels[e]["scenario"] for e in a["events"]]
        if any(s in T.det for s in scen):
            return "tp"
        if all(s == "baseline" for s in scen):
            return "fp"
        return "benign"

    cumulative = []
    for i, lv in enumerate(LEVELS):
        sel = [a for a in known if LEVELS.index(a["level"]) >= i]
        sc, sc_lab, inc, ben, bev = set(), set(), set(), set(), set()
        rules_by_scen = collections.defaultdict(set)
        fpa = 0
        for a in sel:
            if kind(a) == "fp":
                fpa += 1
            for e in a["events"]:
                t = T.labels[e]
                if t["scenario"] == "baseline":
                    bev.add(e)
                elif t["scenario"] in T.det:
                    sc.add(t["scenario"])
                    inc.add(t["incident"])
                    rules_by_scen[t["scenario"]].add(a["rule"])
                    if t["detections"]:
                        sc_lab.add(t["scenario"])
                else:
                    ben.add(t["scenario"])
        generic_only = {s: sorted(r) for s, r in sorted(rules_by_scen.items()) if r <= T.generic.get(s, set())}
        cumulative.append({
            "min_level": lv, "alerts": len(sel), "scenarios": len(sc),
            "scenarios_specific": len(sc) - len(generic_only), "scenarios_on_labelled_event": len(sc_lab),
            "incidents": len(inc),
            "benign_alerted": len(ben), "fp_events": len(bev),
            "fp_events_pct": round(100 * len(bev) / T.n_baseline, 1) if T.n_baseline else None,
            "fp_alerts": fpa, "caught": sorted(sc), "caught_by_generic_rule_only": generic_only,
            "caught_incidents": sorted(inc),
        })

    per_level = []
    for lv in LEVELS:
        sel = [a for a in known if a["level"] == lv]
        if not sel:
            continue
        k = collections.Counter(kind(a) for a in sel)
        row = {"level": lv, "alerts": len(sel), "tp": k["tp"], "baseline_fp": k["fp"],
               "benign_scenario": k["benign"], "precision": round(k["tp"] / len(sel), 2)}
        if T.days:
            groups = set()
            for a in sel:
                if kind(a) != "fp":
                    continue
                first = min(a["events"], key=lambda e: T.order[e])
                groups.add((a["rule"], T.actor.get(first), T.day.get(first)))
            row["baseline_fp_per_day"] = round(k["fp"] / T.days, 1)
            row["grouped_per_day"] = round(len(groups) / T.days, 1)
        per_level.append(row)

    any_level = cumulative[0]
    caught = set(any_level["caught"])
    generic_only = set(any_level["caught_by_generic_rule_only"])
    caught_inc = set(any_level.pop("caught_incidents"))
    for c in cumulative[1:]:
        c.pop("caught_incidents")

    def breakdown(key):
        out = collections.OrderedDict()
        for s in sorted(T.det, key=lambda s: (key(s), s)):
            c = out.setdefault(key(s), {"caught": 0, "caught_specific": 0, "total": 0, "incidents_caught": 0,
                                        "incidents": 0, "missed": [], "caught_by_generic_rule_only": []})
            c["total"] += 1
            c["incidents"] += len(T.inc_by_scen[s])
            c["incidents_caught"] += len(T.inc_by_scen[s] & caught_inc)
            if s not in caught:
                c["missed"].append(s)
                continue
            c["caught"] += 1
            if s in generic_only:
                c["caught_by_generic_rule_only"].append(s)
            else:
                c["caught_specific"] += 1
        return out

    by_source = breakdown(lambda s: T.scen_meta[s]["source"])
    class_rank = {c: i for i, c in enumerate(CLASSES)}
    by_class = collections.OrderedDict(sorted(breakdown(lambda s: T.cls[s]).items(),
                                              key=lambda kv: (class_rank.get(kv[0], len(CLASSES)), kv[0])))

    rules = collections.defaultdict(lambda: {"level": None, "alerts": 0, "tp": 0, "baseline_fp": 0, "benign": 0})
    for a in known:
        r = rules[a["rule"]]
        r["level"] = a["level"]
        r["alerts"] += 1
        r[{"tp": "tp", "fp": "baseline_fp", "benign": "benign"}[kind(a)]] += 1
    rule_rows = [dict(rule=n, precision=round(v["tp"] / v["alerts"], 2), **v) for n, v in rules.items()]
    rule_rows.sort(key=lambda r: (-LEVELS.index(r["level"]), -r["baseline_fp"], -r["tp"], r["rule"]))

    return {
        "alerts": len(alerts), "alert_event_lines": sum(len(a["events"]) for a in alerts),
        "unknown_event_ids": len(unknown), "unknown_event_ids_sample": unknown[:5],
        "neutral_alerts": neutral_alerts, "neutral_events_alerted": neutral_events,
        "cumulative": cumulative, "per_level": per_level, "by_class": by_class, "by_source": by_source,
        "missed": sorted(T.det - caught), "rules": rule_rows,
    }


def md_report(T, runs, headline, meta):
    L = []
    w = L.append
    w("# SIEM evaluation: public detection content on a SimpleEvents night")
    w("")
    w("Generated by `eval/siem/run.sh`. Raw data: `siem.json`. Definitions: `eval/siem/README.md`.")
    w("These are measurements of public rule content and engine setups on synthetic data, not product claims;")
    w("they hold only for the versions recorded below.")
    w("")
    if meta:
        w("## Environment")
        w("")
        for k in ("generated_utc", "repo_commit", "simple_events_version", "simple_events_binary",
                  "simple_events_sha256", "events_sha256", "truth_sha256", "go_version", "python_version",
                  "machine", "cpu", "harness_seconds"):
            if k in meta:
                w(f"- {k.replace('_', ' ')}: `{meta[k]}`")
        if "generate_command" in meta:
            w(f"- data: `{meta['generate_command']}`")
        for name, r in runs.items():
            v = (r.get("engine") or {}).get("versions")
            if v:
                w(f"- {name}: " + ", ".join(f"{k} `{x}`" for k, x in v.items()))
        w("")
    w("## Data")
    w("")
    w(f"- events: {T.n_events:,} ({T.dupes} exact duplicate deliveries share an id; scored on {len(T.labels):,} "
      f"distinct ids)")
    w(f"- baseline events: {T.n_baseline:,}" + (f" over {T.days} days" if T.days else ""))
    if T.no_event:
        w(f"- no-event labels (a change that left no audit record; nothing to alert on, not scored): {T.no_event}")
    by_cls = collections.Counter(T.cls[s] for s in T.det)
    w(f"- detection scenarios: {len(T.det)} ("
      + ", ".join(f"{c} {by_cls[c]}" for c in sorted(by_cls, key=lambda c: (CLASSES.index(c) if c in CLASSES else 99, c)))
      + f"), incidents: {len(T.incidents)}, benign (attribution-only) scenarios: {len(T.benign)}")
    if T.neutral:
        w(f"- neutral events (neither TP nor FP, `neutral_labels` in scoring.json): {len(T.neutral):,}")
    if T.det != T.det_by_labels:
        w(f"- note: scenarios with detection labels in truth.jsonl differ from the scenario list: "
          f"{sorted(T.det ^ T.det_by_labels)}")
    if T.unlisted:
        w(f"- note: scenarios in truth.jsonl but not in `scenarios`: {T.unlisted}")
    w("")
    order = [headline] + [n for n in runs if n != headline] if headline in runs else list(runs)
    w("## Detection and false positives, cumulative at each minimum level")
    w("")
    w("| run | min level | scenarios | caught for the specific behaviour | incidents | benign alerted | FP events "
      "| FP alerts | scenarios on labelled event |")
    w("|---|---|---|---|---|---|---|---|---|")
    for name in order:
        s = runs[name]["score"]
        for i, c in enumerate(s["cumulative"][:4]):
            label = f"**{name}**" if i == 0 and name == headline else (name if i == 0 else "")
            w(f"| {label} | {c['min_level']} | {c['scenarios']}/{len(T.det)} | {c['scenarios_specific']}/{len(T.det)} "
              f"| {c['incidents']}/{len(T.incidents)} "
              f"| {c['benign_alerted']}/{len(T.benign)} | {c['fp_events']:,} ({c['fp_events_pct']}%) "
              f"| {c['fp_alerts']:,} | {c['scenarios_on_labelled_event']}/{len(T.det)} |")
    w("")
    w("## Detection by scenario class, any level")
    w("")
    w("A notable_change scenario is a legitimate change a security team wants to see, not an attack; a "
      "misconfiguration is a risky change made by an insider.")
    w("")
    w("| run | class | scenarios | caught for the specific behaviour | incidents | missed |")
    w("|---|---|---|---|---|---|")
    for name in order:
        s = runs[name]["score"]
        for i, (cls, v) in enumerate(s["by_class"].items()):
            label = (f"**{name}**" if name == headline else name) if i == 0 else ""
            w(f"| {label} | {cls} | {v['caught']}/{v['total']} | {v['caught_specific']}/{v['total']} "
              f"| {v['incidents_caught']}/{v['incidents']} | {', '.join(f'`{m}`' for m in v['missed']) or 'none'} |")
    w("")
    w("\"Caught for the specific behaviour\" leaves out a scenario whose only catching rules are listed for it in "
      "`generic_rules` (eval/siem/scoring.json): rules that match the API call whatever its content.")
    w("")
    for name in order:
        s = runs[name]["score"]
        w(f"## Per level, not cumulative: {name}")
        w("")
        perday = T.days is not None
        hdr = "| level | alerts | TP | baseline FP" + (" (per day; grouped per day)" if perday else "") + \
              " | benign-scenario alerts | precision |"
        w(hdr)
        w("|---|---|---|---|---|---|")
        for r in s["per_level"]:
            fp = f"{r['baseline_fp']:,}"
            if perday:
                fp += f" ({r['baseline_fp_per_day']}; {r['grouped_per_day']})"
            w(f"| {r['level']} | {r['alerts']:,} | {r['tp']} | {fp} | {r['benign_scenario']} | {r['precision']:.2f} |")
        w("")
        w("Catches by scenario class (any level): " + "; ".join(
            f"{c} {v['caught']}/{v['total']}" for c, v in s["by_class"].items()) + ".")
        w("")
        w("Catches by scenario source (any level): " + "; ".join(
            f"{src} {v['caught']}/{v['total']}" for src, v in s["by_source"].items()) + ".")
        w("")
        w("Missed detection scenarios: " + (", ".join(f"`{m}`" for m in s["missed"]) or "none") + ".")
        gen = s["cumulative"][0]["caught_by_generic_rule_only"]
        if gen:
            w("")
            w("Caught only by a generic rule (counted as caught, not as caught for the specific behaviour): " + "; ".join(
                f"`{sc}` ({', '.join(r)})" for sc, r in gen.items()) + ".")
        if s["neutral_alerts"] or s["neutral_events_alerted"]:
            w("")
            w(f"Neutral: {s['neutral_alerts']} alerts on neutral events only, and {s['neutral_events_alerted']} "
              f"neutral events alerted, left out of every count.")
        if s["unknown_event_ids"]:
            w("")
            w(f"Warning: {s['unknown_event_ids']} alert event ids are not in truth.jsonl and were ignored.")
        w("")
        top = [r for r in s["rules"] if LEVELS.index(r["level"]) >= 2 and r["baseline_fp"] + r["tp"] > 0][:15]
        if top:
            w(f"Rules at medium and above, by level then baseline FP alerts (top {len(top)}):")
            w("")
            w("| rule | level | alerts | TP | baseline FP | benign-scenario | precision |")
            w("|---|---|---|---|---|---|---|")
            for r in top:
                w(f"| {r['rule']} | {r['level']} | {r['alerts']} | {r['tp']} | {r['baseline_fp']} | {r['benign']} "
                  f"| {r['precision']:.2f} |")
            w("")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--truth", required=True)
    ap.add_argument("--scenarios", required=True)
    ap.add_argument("--events")
    ap.add_argument("--run", action="append", default=[], metavar="NAME=DIR", required=True)
    ap.add_argument("--headline")
    ap.add_argument("--meta")
    ap.add_argument("--json")
    ap.add_argument("--md")
    ap.add_argument("--scoring", default=DEFAULT_SCORING,
                    help="generic_rules and neutral_labels (default: scoring.json next to this file); '' for none")
    ap.add_argument("--redact", action="append", default=[], metavar="TEXT=REPLACEMENT",
                    help="replace local paths in the written reports, e.g. the work directory with $WORK")
    a = ap.parse_args()
    redactions = [r.partition("=")[::2] for r in a.redact]
    redactions.sort(key=lambda r: -len(r[0]))

    def redact(text):
        for old, new in redactions:
            if old:
                text = text.replace(old, new)
        return text

    generic, neutral = load_scoring(a.scoring)
    T = Truth(a.truth, a.scenarios, a.events, generic, neutral)
    runs = collections.OrderedDict()
    for spec in a.run:
        name, _, d = spec.partition("=")
        eng = os.path.join(d, "engine.json")
        runs[name] = {
            "dir": d,
            "engine": json.load(open(eng, encoding="utf-8")) if os.path.exists(eng) else None,
            "score": score_run(T, load_alerts(os.path.join(d, "alerts.jsonl"))),
        }
    headline = a.headline or next(iter(runs))
    meta = json.load(open(a.meta, encoding="utf-8")) if a.meta else {}
    md = redact(md_report(T, runs, headline, meta))
    sys.stdout.write(md)
    if a.md:
        with open(a.md, "w", encoding="utf-8") as f:
            f.write(md)
    if a.json:
        out = {
            "schema": "simple-events/eval/siem/v1",
            "meta": meta,
            "data": {
                "events": T.n_events, "distinct_event_ids": len(T.labels), "duplicate_deliveries": T.dupes,
                "no_event_labels": T.no_event,
                "baseline_events": T.n_baseline, "days": T.days,
                "detection_scenarios": sorted(T.det), "incidents": len(T.incidents),
                "detection_scenarios_by_class": {c: sorted(x for x in T.det if T.cls[x] == c)
                                                 for c in sorted({T.cls[x] for x in T.det})},
                "neutral_events": len(T.neutral),
                "generic_rules": {k: sorted(v) for k, v in sorted(T.generic.items())},
                "incidents_by_scenario": {s: len(v) for s, v in sorted(T.inc_by_scen.items())},
                "benign_scenarios": sorted(T.benign),
                "detection_scenarios_by_labels_differ": sorted(T.det ^ T.det_by_labels),
                "listed_detection_scenarios_not_generated": T.not_generated,
                "scenarios_not_listed": T.unlisted,
            },
            "headline": headline,
            "runs": runs,
        }
        text = json.dumps(out, indent=1)
        for old, new in redactions:
            if old:
                text = text.replace(json.dumps(old)[1:-1], json.dumps(new)[1:-1])
        with open(a.json, "w", encoding="utf-8") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
