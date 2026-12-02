"""Derive the stable event id of each vendor-native record, the same id `generate --labels` writes as `event_id`.

Engines use this to turn "the engine matched line N" or "the engine matched this stored document" into an id that
score.py can join with truth.jsonl. The id is computed from the record itself (never from the labels), so an engine
cannot see the answer key through it.

    python3 -I eventids.py EVENTS.jsonl > ids.txt     one id per line; line N is the id of event line N

Standard library only. Ids per source:
    AWS CloudTrail       eventID
    GCP audit log        <project id from logName>/<insertId>
    Okta System Log      uuid
    GitHub audit log     _document_id
    Workspace Reports    <id.customerId>/<id.uniqueQualifier>
"""
import json
import sys


def event_id(rec):
    if not isinstance(rec, dict):
        return None
    if "eventID" in rec and "eventSource" in rec:
        return rec["eventID"]
    if "insertId" in rec and "logName" in rec:
        parts = str(rec["logName"]).split("/")
        project = parts[1] if len(parts) > 1 and parts[0] == "projects" else "?"
        return f"{project}/{rec['insertId']}"
    if "uuid" in rec and "eventType" in rec:
        return rec["uuid"]
    if "_document_id" in rec:
        return rec["_document_id"]
    if rec.get("kind") == "admin#reports#activity":
        i = rec.get("id") or {}
        return f"{i.get('customerId')}/{i.get('uniqueQualifier')}"
    return None


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: eventids.py EVENTS.jsonl")
    out = sys.stdout
    unknown = 0
    with open(argv[1], encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            eid = event_id(json.loads(line))
            if eid is None:
                unknown += 1
                eid = f"line:{n}"
            out.write(eid + "\n")
    if unknown:
        print(f"eventids: {unknown} records of unknown shape, written as line:N", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
