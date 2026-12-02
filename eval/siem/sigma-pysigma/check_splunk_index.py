"""Check that a Splunk index holds exactly the night in EVENTS before the converted queries run against it.

    python3 -I check_splunk_index.py EVENTS EVENTIDS_PY INDEX OUT.json

Reads SPLUNK_URL, SPLUNK_USER, SPLUNK_PASSWORD and SPLUNK_INSECURE like run_queries.py. Exits 3 (prerequisite
missing: the engine is reported as skipped) when the index is empty or holds a different night, since every alert
would then be scored against the wrong labels. Standard library only.
"""
import collections
import importlib.util
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_queries import Client, splunk_search  # noqa: E402


def main(argv):
    if len(argv) != 5:
        sys.exit(__doc__)
    events, eventids_py, index, out_path = argv[1:]
    spec = importlib.util.spec_from_file_location("eventids", eventids_py)
    eventids = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(eventids)
    want = collections.Counter()
    with open(events, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                want[eventids.event_id(json.loads(line))] += 1
    raws, n, err = splunk_search(Client("splunk"), index, "*")
    if err:
        print(f"check_splunk_index: search failed: {err}", file=sys.stderr)
        sys.exit(3)
    got = collections.Counter()
    for r in raws:
        try:
            got[eventids.event_id(json.loads(r))] += 1
        except (TypeError, ValueError):
            got[None] += 1
    rep = {"index": index, "events_in_file": sum(want.values()), "distinct_in_file": len(want),
           "events_in_index": n, "distinct_in_index": len([k for k in got if k]),
           "unparsed_in_index": got.get(None, 0),
           "missing_from_index": len(set(want) - set(got)), "extra_in_index": len(set(got) - set(want) - {None})}
    json.dump(rep, open(out_path, "w", encoding="utf-8"), indent=1)
    print("check_splunk_index: " + ", ".join(f"{k} {v}" for k, v in rep.items()), file=sys.stderr)
    if n == 0:
        print(f"check_splunk_index: index {index} is empty; run the Splunk engine first (ENGINES=\"splunk "
              f"sigma-pysigma\" with SPLUNK_KEEP=1)", file=sys.stderr)
        sys.exit(3)
    if rep["missing_from_index"] or rep["extra_in_index"]:
        print(f"check_splunk_index: index {index} holds a different night than EVENTS; run the Splunk engine on this "
              f"night first", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main(sys.argv)
