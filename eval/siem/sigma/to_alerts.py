"""Turn Zircolite JSON output into the harness's alerts.jsonl.

    python3 -I to_alerts.py ZIRCOLITE.json IDS.txt OUT.jsonl --prefix P [--rowmap IDX] [--skip LIST ...]

ZIRCOLITE.json  Zircolite `-o` output (a list of fired rules, each with `matches`).
IDS.txt         one event id per line of the events file Zircolite read the originals from (eventids.py).
--rowmap IDX    the rows Zircolite numbered are lines of a derived file (the Workspace parser output); IDX maps each
                of its lines to the 1-based line of the original event.
--skip LIST     a Suzaku do-not-load list (`<uuid> # reason` per line). Alerts from those rule ids are dropped, as
                Suzaku itself does when it loads rules. Repeatable.
--prefix P      prefix for alert ids, so alerts from several Zircolite runs stay distinct in one file.

Each output line is one (alert, event) pair:
    {"alert": "<P>-<n>", "rule": title, "rule_id": id, "level": level, "event_id": id}
A stateless rule match is one alert on one event; a correlation alert lists every event it covers under one
alert id. Output is appended, so several runs can feed one alerts.jsonl. Prints counts to stderr.
Standard library only.
"""
import argparse
import json
import re
import sys

UUID = re.compile(r"^\s*([0-9a-fA-F-]{36})\b")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zircolite_json")
    ap.add_argument("ids")
    ap.add_argument("out")
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--rowmap")
    ap.add_argument("--skip", action="append", default=[])
    a = ap.parse_args()

    with open(a.ids, encoding="utf-8") as f:
        ids = f.read().split("\n")
    rowmap = None
    if a.rowmap:
        with open(a.rowmap, encoding="utf-8") as f:
            rowmap = [int(x) for x in f.read().split()]
    skip = set()
    for path in a.skip:
        with open(path, encoding="utf-8") as f:
            for line in f:
                m = UUID.match(line)
                if m:
                    skip.add(m.group(1).lower())

    def to_id(row):
        row = int(row)
        if rowmap is not None:
            row = rowmap[row - 1]
        return ids[row - 1]

    with open(a.zircolite_json, encoding="utf-8") as f:
        fired = json.load(f)
    n_alerts = n_lines = n_skipped = 0
    with open(a.out, "a", encoding="utf-8") as out:
        for r in fired:
            if str(r.get("id", "")).lower() in skip:
                n_skipped += len(r.get("matches") or [])
                continue
            for m in r.get("matches") or []:
                if "row_id" in m:
                    rows = [m["row_id"]]
                else:
                    rows = [str(x).split(":")[-1] for x in m.get("event_ids") or []]
                if not rows:
                    continue
                n_alerts += 1
                aid = f"{a.prefix}-{n_alerts}"
                for eid in dict.fromkeys(to_id(x) for x in rows):
                    out.write(json.dumps({"alert": aid, "rule": r["title"], "rule_id": r.get("id"),
                                          "level": r.get("rule_level"), "event_id": eid}) + "\n")
                    n_lines += 1
    print(f"to_alerts[{a.prefix}]: {len(fired)} rules fired, {n_alerts} alerts kept, {n_skipped} dropped by skip "
          f"lists, {n_lines} alert-event lines", file=sys.stderr)


if __name__ == "__main__":
    main()
