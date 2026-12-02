"""Run the enabled prebuilt rules over the night with Kibana's own detection engine, then read the alerts.

    python3 -I detect.py [--collect-only] SETUP.json EVENTIDS_PY EVENTS START END ALERTS.jsonl OUT.json

--collect-only skips step 1 and reads the results of manual runs that already finished (since DETECT_SINCE, an
ISO time, default all of the event log).

Reads ES_URL, KIBANA_URL, ES_USER, ES_PASSWORD (see client.py). Standard library only.

1. Manual rule run. For every rule setup.py enabled, the alerting framework's backfill API
   (`POST /internal/alerting/rules/backfill/_schedule`, what the Security UI's "Manual run" calls in 8.17) is asked to
   run the rule from START to END. Kibana splits the range into one execution per rule interval and runs each
   execution as if it were the scheduled run at that time: the rule's own lookback (`from`), `max_signals`,
   exceptions, severity and risk overrides, suppression and, for new_terms rules, the history window, all relative to
   that execution's time. This script only waits until every backfill is done.
2. Execution records. Per rule, the outcome of every execution is read from Kibana's event log
   (`.kibana-event-log-*`, action `execute-backfill`), with the error and warning messages the detection engine wrote.
3. Alerts. Every alert in `.alerts-security.alerts-default` is read. Its source events are the depth-0 ancestors
   (`kibana.alert.ancestors`); an EQL sequence alert also takes the ancestors of its group (the building-block alerts
   that hold the sequence's events). Each source document's
   `event.original` gives the record and, through eventids.py, its event id. Building-block alerts (from rules marked
   as building blocks) are hidden from the Alerts page by default, so they are written apart to
   `building_block_alerts.jsonl` and left out of ALERTS.jsonl; the count is recorded.

ALERTS.jsonl: {alert, rule, rule_id, level, event_id} per (alert, source event); level is `kibana.alert.severity`.
Source events that are not in EVENTS (the history weeks) are not written; the count is recorded.
"""
import collections
import datetime
import importlib.util
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import client  # noqa: E402

ALERTS_INDEX = ".alerts-security.alerts-default"
BACKFILL = "/internal/alerting/rules/backfill"


def load_eventids(path):
    spec = importlib.util.spec_from_file_location("eventids", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# One backfill runs its executions one after another, so a rule with a short interval (External Alerts runs every
# minute: 10,080 executions in a week) would finish hours after the others. Its range is split into consecutive
# manual runs of at most this many executions, which Kibana runs in parallel. The boundaries fall on multiples of
# the rule's interval from START, so the execution times are exactly those of one manual run over the whole range
# (Kibana keeps no state between the executions of a manual run).
MAX_RUNS_PER_BACKFILL = 1008


def parse_time(t):
    return datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))


def fmt_time(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def interval_of(rule):
    v = rule.get("interval") or "5m"
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}[v[-1]]
    return datetime.timedelta(seconds=int(v[:-1]) * unit)


def ranges(rule, start, end):
    t0, t1 = parse_time(start), parse_time(end)
    step = interval_of(rule) * MAX_RUNS_PER_BACKFILL
    out, t = [], t0
    while t < t1:
        u = min(t + step, t1)
        out.append((fmt_time(t), fmt_time(u)))
        t = u
    return out


def schedule(kb, rules, start, end, report):
    sched_errors = []
    scheduled = set()
    items = [(r, a, b) for r in rules for a, b in ranges(r, start, end)]
    for i in range(0, len(items), 100):
        batch = items[i:i + 100]
        body = [{"rule_id": r["id"], "start": a, "end": b} for r, a, b in batch]
        res = kb.call("POST", f"{BACKFILL}/_schedule", body, timeout=1800)
        for (r, a, b), item in zip(batch, res):
            if "error" in item:
                sched_errors.append({"rule": r["name"], "type": r["type"], "range": [a, b],
                                     "error": item["error"].get("message")})
            else:
                scheduled.add(r["id"])
                report["per_rule"][r["id"]]["runs_scheduled"] += len(item.get("schedule") or [])
                report["per_rule"][r["id"]]["manual_runs"] = report["per_rule"][r["id"]].get("manual_runs", 0) + 1
    report["backfill"] = {"start": start, "end": end, "rules_scheduled": len(scheduled), "manual_runs": len(items),
                          "max_executions_per_manual_run": MAX_RUNS_PER_BACKFILL, "schedule_errors": sched_errors}
    print(f"detect: {len(items)} manual runs scheduled for {len(scheduled)} rules ({len(sched_errors)} refused)",
          file=sys.stderr)


def backfills_left(kb):
    return kb.call("POST", f"{BACKFILL}/_find?per_page=1&page=1").get("total", 0)


def executions_done(es, start_wall):
    q = {"bool": {"filter": [{"term": {"event.provider": "alerting"}}, {"term": {"event.action": "execute-backfill"}},
                             {"range": {"@timestamp": {"gte": start_wall}}}]}}
    return es.call("POST", "/.kibana-event-log-*/_count?ignore_unavailable=true", {"query": q})["count"]


def wait(kb, es, report, total_runs, start_wall, poll=30, stall_limit=3600):
    """Wait until Kibana has finished (and deleted) every backfill. Progress is the count of finished executions
    in the event log."""
    t0 = time.time()
    last_change, last, last_print = time.time(), -1, 0.0
    while True:
        left = backfills_left(kb)
        if left == 0:
            break
        done = executions_done(es, start_wall)
        if done != last:
            last, last_change = done, time.time()
        elif time.time() - last_change > stall_limit:
            raise SystemExit(f"detect: no progress for {stall_limit} s with {left} rules still running")
        if time.time() - last_print > 300:
            last_print = time.time()
            rate = done / max(time.time() - t0, 1)
            eta = (total_runs - done) / rate if rate > 0 else float("inf")
            print(f"detect: {done}/{total_runs} rule executions done, {left} rules still running, {rate:.1f}/s, "
                  f"about {eta / 60:.0f} min left", file=sys.stderr)
        time.sleep(poll)
    report["backfill"]["seconds"] = round(time.time() - t0, 1)


def event_log(es, report, start_wall):
    """Per rule: executions by outcome and the messages the detection engine logged."""
    q = {"bool": {"filter": [
        {"term": {"event.provider": "alerting"}},
        {"term": {"event.action": "execute-backfill"}},
        {"range": {"@timestamp": {"gte": start_wall}}},
    ]}}
    body = {"size": 0, "query": q, "aggs": {"rule": {"terms": {"field": "rule.id", "size": 2000}, "aggs": {
        "outcome": {"terms": {"field": "event.outcome", "size": 10}},
        "errors": {"filter": {"exists": {"field": "error.message"}},
                   "aggs": {"h": {"top_hits": {"size": 50, "_source": ["error.message"]}}}},
        "new_alerts": {"sum": {"field": "kibana.alert.rule.execution.metrics.alert_counts.new"}},
    }}}}
    r = es.call("POST", "/.kibana-event-log-*/_search?ignore_unavailable=true", body)
    for b in r["aggregations"]["rule"]["buckets"]:
        pr = report["per_rule"].get(b["key"])
        if pr is None:
            continue
        pr["executions"] = b["doc_count"]
        pr["outcomes"] = {o["key"]: o["doc_count"] for o in b["outcome"]["buckets"]}
        msgs = []
        for h in b["errors"]["h"]["hits"]["hits"]:
            m = ((h["_source"].get("error") or {}).get("message") or "")[:300]
            if m not in msgs:
                msgs.append(m)
        pr["error_messages"] = msgs[:3]
    # The detection engine's own status records: warnings such as "max alerts reached" or missing indices.
    q2 = {"bool": {"filter": [
        {"term": {"event.provider": "securitySolution.ruleExecution"}},
        {"terms": {"kibana.alert.rule.execution.status": ["partial failure", "failed"]}},
        {"range": {"@timestamp": {"gte": start_wall}}},
    ]}}
    body2 = {"size": 0, "query": q2, "aggs": {"rule": {"terms": {"field": "rule.id", "size": 2000}, "aggs": {
        "status": {"terms": {"field": "kibana.alert.rule.execution.status", "size": 5}},
        "msg": {"top_hits": {"size": 50, "_source": ["message"]}},
    }}}}
    try:
        r2 = es.call("POST", "/.kibana-event-log-*/_search?ignore_unavailable=true", body2)
        for b in r2["aggregations"]["rule"]["buckets"]:
            pr = report["per_rule"].get(b["key"])
            if pr is None:
                continue
            pr["engine_status"] = {s["key"]: s["doc_count"] for s in b["status"]["buckets"]}
            msgs = []
            for h in b["msg"]["hits"]["hits"]:
                m = (h["_source"].get("message") or "")[:300]
                if m not in msgs:
                    msgs.append(m)
            pr["engine_messages"] = msgs[:3]
    except client.HTTPError as e:  # message is a text field in some versions; keep going without samples
        report["engine_status_error"] = str(e)[:300]


def originals(es, refs):
    """{(index, id): event.original} for the given source document references."""
    out = {}
    refs = list(refs)
    for i in range(0, len(refs), 1000):
        docs = [{"_index": ix, "_id": did, "_source": ["event.original"]} for ix, did in refs[i:i + 1000]]
        r = es.call("POST", "/_mget", {"docs": docs})
        for d in r["docs"]:
            if d.get("found"):
                out[(d["_index"], d["_id"])] = ((d["_source"].get("event") or {}).get("original"))
    return out


def main(argv):
    collect_only = "--collect-only" in argv
    argv = [a for a in argv if a != "--collect-only"]
    if len(argv) != 8:
        sys.exit(__doc__)
    setup_path, eventids_py, events, start, end, alerts_path, out_path = argv[1:]
    eventids = load_eventids(eventids_py)
    night_ids = set()
    for line in open(events, encoding="utf-8"):
        if line.strip():
            eid = eventids.event_id(json.loads(line))
            if eid:
                night_ids.add(eid)
    setup = json.load(open(setup_path, encoding="utf-8"))
    rules = [r for r in setup["rules"] if r.get("enabled")]
    es, kb = client.es(), client.kibana()
    report = {"per_rule": {r["id"]: {"name": r["name"], "rule_id": r["rule_id"], "type": r["type"],
                                     "interval": r["interval"], "from": r["from"], "max_signals": r["max_signals"],
                                     "building_block": r["building_block"], "runs_scheduled": 0, "executions": 0,
                                     "outcomes": {}, "error_messages": [], "alerts": 0}
                          for r in rules}}
    start_wall = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))

    if collect_only:
        # Read the results of manual runs that already finished (START_WALL from the environment, default: all).
        start_wall = os.environ.get("DETECT_SINCE", "1970-01-01T00:00:00Z")
        report["backfill"] = {"start": start, "end": end, "collect_only": True, "schedule_errors": []}
    else:
        schedule(kb, rules, start, end, report)
        total_runs = sum(p["runs_scheduled"] for p in report["per_rule"].values())
        report["backfill"]["executions_scheduled"] = total_runs
        wait(kb, es, report, total_runs, start_wall)
    es.call("POST", f"/{ALERTS_INDEX}/_refresh", ok404=True)
    event_log(es, report, start_wall)

    # Alerts.
    src = ["kibana.alert.rule.uuid", "kibana.alert.rule.rule_id", "kibana.alert.rule.name", "kibana.alert.severity",
           "kibana.alert.building_block_type", "kibana.alert.group.id", "kibana.alert.ancestors",
           "kibana.alert.rule.type", "kibana.alert.rule.execution.type", "kibana.alert.suppression.docs_count",
           "kibana.alert.original_time", "kibana.alert.threshold_result"]
    alerts = []
    for h in client.scan(es, ALERTS_INDEX, {"match_all": {}}, src):
        s = h["_source"]
        g = lambda k: s.get(k) if k in s else None  # alert documents use flat dotted keys
        alerts.append({"id": h["_id"], "rule_uuid": g("kibana.alert.rule.uuid"), "rule_id": g("kibana.alert.rule.rule_id"),
                       "name": g("kibana.alert.rule.name"), "severity": g("kibana.alert.severity"),
                       "bb": bool(g("kibana.alert.building_block_type")), "group": g("kibana.alert.group.id"),
                       "type": g("kibana.alert.rule.type"), "exec_type": g("kibana.alert.rule.execution.type"),
                       "suppressed": g("kibana.alert.suppression.docs_count") or 0,
                       "ancestors": [a for a in (g("kibana.alert.ancestors") or [])
                                     if a.get("depth") == 0 and a.get("type") == "event"]})
    group_src = collections.defaultdict(list)
    for a in alerts:
        if a["group"]:
            group_src[a["group"]] += a["ancestors"]
    refs = set()
    not_stored = collections.Counter()
    for a in alerts:
        # A sequence alert (not a building block, with a group id) covers the events of its whole group.
        anc = a["ancestors"] + (group_src.get(a["group"], []) if a["group"] and not a["bb"] else [])
        stored = set()
        for x in anc:
            ix = x.get("index") or ""
            if not ix:
                # The placeholder of an EQL sequence's "missing event" step: there is no document behind it.
                not_stored["sequence_missing_event_placeholders"] += 1
            elif "*" in ix or "," in ix:
                # A threshold alert's ancestor is a synthetic document named after the rule's index patterns.
                not_stored["threshold_synthetic_ancestors"] += 1
            else:
                stored.add((ix, x["id"]))
        a["refs"] = sorted(stored)
        refs.update(a["refs"])
    orig = originals(es, refs)

    stats = collections.Counter()
    by_rule = collections.Counter()
    with open(alerts_path, "w", encoding="utf-8") as out, \
            open(os.path.join(os.path.dirname(os.path.abspath(alerts_path)), "building_block_alerts.jsonl"), "w",
                 encoding="utf-8") as bbout:
        for a in alerts:
            stats["alerts"] += 1
            stats[f"execution_type:{a['exec_type']}"] += 1
            if a["exec_type"] != "manual":
                # Raised by a rule's live schedule, not by the manual run over the night (for example while records
                # were being replayed on a stack whose rules were already enabled). Not part of the result.
                stats["alerts_from_live_schedule_ignored"] += 1
                continue
            if a["suppressed"]:
                stats["alerts_with_suppressed_duplicates"] += 1
                stats["suppressed_duplicates"] += a["suppressed"]
            sink = bbout if a["bb"] else out
            stats["building_block_alerts" if a["bb"] else "shown_alerts"] += 1
            if a["group"] and not a["ancestors"]:
                stats["sequence_alerts"] += 1
            if a["rule_uuid"] in report["per_rule"]:
                report["per_rule"][a["rule_uuid"]]["alerts"] += 1
            written = 0
            for ref in a["refs"]:
                o = orig.get(ref)
                eid = None
                if o:
                    try:
                        eid = eventids.event_id(json.loads(o))
                    except ValueError:
                        eid = None
                if eid is None:
                    stats["source_events_without_original"] += 1
                    continue
                if eid not in night_ids:
                    stats["source_events_outside_night"] += 1
                    continue
                sink.write(json.dumps({"alert": a["id"], "rule": a["name"], "rule_id": a["rule_id"],
                                       "level": a["severity"], "event_id": eid}) + "\n")
                written += 1
            if not a["refs"]:
                stats["alerts_without_source_events"] += 1
                by_rule[f"no source: {a['name']} ({a['type']})"] += 1
            elif not written:
                stats["alerts_with_no_night_event"] += 1

    pr = report["per_rule"].values()
    report["summary"] = {
        "rules_enabled": len(rules),
        "rules_by_type": dict(collections.Counter(p["type"] for p in pr)),
        "executions": sum(p["executions"] for p in pr),
        "executions_by_outcome": dict(sum((collections.Counter(p["outcomes"]) for p in pr), collections.Counter())),
        "rules_with_failed_executions": sum(1 for p in pr if p["outcomes"].get("failure")),
        "rules_with_engine_warnings": sum(1 for p in pr if p.get("engine_status")),
        "rules_that_alerted": sum(1 for p in pr if p["alerts"]),
        "rules_never_executed": sorted(p["name"] for p in pr if not p["executions"]),
        **stats,
        **not_stored,
        "alerts_without_source_by_rule": dict(by_rule),
    }
    report["per_rule"] = sorted(report["per_rule"].values(), key=lambda p: (-p["alerts"], p["name"]))
    json.dump(report, open(out_path, "w", encoding="utf-8"), indent=1)
    s = report["summary"]
    print(f"detect: {s['rules_enabled']} rules, {s['executions']} executions "
          f"({s['executions_by_outcome']}), {s['rules_that_alerted']} rules alerted, {s.get('shown_alerts', 0)} alerts "
          f"(+{s.get('building_block_alerts', 0)} building block)", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
