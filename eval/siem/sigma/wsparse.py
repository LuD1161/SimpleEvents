"""Workspace Reports API parameter parser: the log-pipeline step Sigma rules for Workspace assume.

Admin SDK Reports API activities carry their detail as `events[].parameters[]`, a list of
{name, value | multiValue | boolValue | intValue | multiIntValue} pairs. Rules written for these records
(Suzaku `suzaku/gws`) test fields such as `is_suspicious` or `login_type` directly, so a pipeline has to lift
each parameter to a field first. Zircolite does not: it stores the list as one string, and no rule matches.

For every Workspace record in EVENTS, this writes one flat record per entry of `events[]`:
    kind, id, actor, ipAddress (unchanged), eventName and eventType (from the entry), and one field per parameter.
Parameters with no value are left out, as the API does for unset flags. Nested messageValue parameters are skipped.

    python3 -I wsparse.py EVENTS.jsonl OUT.jsonl OUT.idx

OUT.idx has one line per OUT.jsonl record: the 1-based line number of the source record in EVENTS, so matches on
the parsed records can be traced back to the original event. Non-Workspace records are ignored.
Standard library only.
"""
import json
import sys

VALUE_KEYS = ("value", "multiValue", "boolValue", "intValue", "multiIntValue")


def flatten(rec):
    base = {k: rec[k] for k in ("kind", "id", "actor", "ipAddress") if k in rec}
    for ev in rec.get("events") or []:
        out = dict(base)
        out["eventName"] = ev.get("name")
        out["eventType"] = ev.get("type")
        for p in ev.get("parameters") or []:
            name = p.get("name")
            if not name:
                continue
            for k in VALUE_KEYS:
                if k in p:
                    out[name] = p[k]
                    break
        yield out


def main(argv):
    if len(argv) != 4:
        sys.exit("usage: wsparse.py EVENTS.jsonl OUT.jsonl OUT.idx")
    n_in = n_out = 0
    with open(argv[1], encoding="utf-8") as src, open(argv[2], "w", encoding="utf-8") as out, \
            open(argv[3], "w", encoding="utf-8") as idx:
        for line_no, line in enumerate(src, 1):
            rec = json.loads(line)
            if rec.get("kind") != "admin#reports#activity":
                continue
            n_in += 1
            for flat in flatten(rec):
                out.write(json.dumps(flat) + "\n")
                idx.write(f"{line_no}\n")
                n_out += 1
    print(f"wsparse: {n_in} Workspace records, {n_out} parsed records", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
