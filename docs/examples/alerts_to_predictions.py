#!/usr/bin/env python3
"""Turn a SIEM alerts export into a SimpleEvents predictions file (pred.jsonl).

Usage:
    python3 alerts_to_predictions.py --mapping mapping.json alerts.json > pred.jsonl

mapping.json maps each of your rule names to the SimpleEvents detection ids it detects:
    {"CloudTrail logging stopped": ["logging_disabled"], "Okta MFA reset": "okta_mfa_factor_reset"}

The export may be any of:
  * CSV with a header row (a Splunk "Export results" or search/jobs/export with output_mode=csv);
  * JSON Lines, one result per line, optionally wrapped as {"result": {...}} (Splunk output_mode=json);
  * a JSON array of results;
  * an Elasticsearch _search response ({"hits": {"hits": [{"_source": {...}}]}}).

Each result needs the rule name (the first of --rule-field that is present) and the matched record: either the
record's own fields, or the whole record as JSON in a "_raw" field (Splunk). The event_id is taken from the
record the way `simple-events score` expects it (scoring.md, "Writing a predictions file"):

    aws        eventID
    okta       uuid
    github     _document_id
    gcp        <projectId>/<insertId>          (projectId from logName "projects/<id>/logs/...")
    workspace  <id.customerId>/<id.uniqueQualifier>

Rows are merged per event_id, so an event that several rules (or a re-delivery) alerted on becomes one row.
Only the Python standard library is used.
"""

import argparse
import csv
import io
import json
import sys

DEFAULT_RULE_FIELDS = ["rule", "kibana.alert.rule.name", "search_name", "rule.name"]


def get(rec, path):
    """Return rec[path] for a flat dotted key ("id.uniqueQualifier" in a CSV) or a nested one."""
    if not isinstance(rec, dict):
        return None
    if path in rec:
        return rec[path]
    head, dot, rest = path.partition(".")
    if dot and head in rec:
        return get(rec[head], rest)
    return None


def text(v):
    if v is None or v == "":
        return None
    return str(v)


def event_id(rec):
    """The SimpleEvents event_id of a raw record, or None when it has no usable id."""
    insert_id = text(get(rec, "insertId"))
    if insert_id:  # gcp
        project = None
        log_name = text(get(rec, "logName")) or ""
        parts = log_name.split("/")
        if len(parts) > 1 and parts[0] == "projects":
            project = parts[1]
        project = project or text(get(rec, "resource.labels.project_id"))
        return project + "/" + insert_id if project else None
    qualifier = text(get(rec, "id.uniqueQualifier"))
    if qualifier:  # workspace
        customer = text(get(rec, "id.customerId"))
        return customer + "/" + qualifier if customer else None
    for field in ("eventID", "uuid", "_document_id"):  # aws, okta, github
        v = text(get(rec, field))
        if v:
            return v
    return None


def rows(data):
    """Yield the result rows of an export, whatever its format."""
    stripped = data.lstrip()
    if not stripped:
        return
    if stripped[0] in "[{":
        try:
            doc = json.loads(data)
        except json.JSONDecodeError:
            doc = None  # JSON Lines
        if isinstance(doc, list):
            yield from doc
            return
        if isinstance(doc, dict) and isinstance(doc.get("hits"), dict):
            for hit in doc["hits"].get("hits", []):
                yield hit.get("_source", {})
            return
        lines = [doc] if isinstance(doc, dict) else (json.loads(ln) for ln in data.splitlines() if ln.strip())
        for row in lines:
            if isinstance(row, dict) and isinstance(row.get("result"), dict):
                yield row["result"]  # Splunk output_mode=json
            elif isinstance(row, dict) and "result" not in row and "lastrow" not in row:
                yield row
        return
    yield from csv.DictReader(io.StringIO(data))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mapping", required=True, help="JSON object: rule name -> detection id or list of ids")
    ap.add_argument("--rule-field", action="append",
                    help="field holding the rule name (repeatable; default: %s)" % ", ".join(DEFAULT_RULE_FIELDS))
    ap.add_argument("export", help="the alerts export file")
    args = ap.parse_args()

    with open(args.mapping, encoding="utf-8") as f:
        mapping = {k: [v] if isinstance(v, str) else list(v) for k, v in json.load(f).items()}
    rule_fields = args.rule_field or DEFAULT_RULE_FIELDS
    with open(args.export, encoding="utf-8") as f:
        data = f.read()

    preds = {}  # event_id -> set of detection ids, in first-seen order of event_id
    unmapped, no_id = {}, 0
    for row in rows(data):
        rule = next((text(get(row, fld)) for fld in rule_fields if text(get(row, fld))), None)
        rec = row
        if isinstance(row.get("_raw"), str):
            try:
                rec = json.loads(row["_raw"])
            except json.JSONDecodeError:
                pass
        eid = event_id(rec)
        if eid is None:
            no_id += 1
            continue
        if rule not in mapping:
            unmapped[rule] = unmapped.get(rule, 0) + 1
            continue
        preds.setdefault(eid, set()).update(mapping[rule])

    for eid, dets in preds.items():
        sys.stdout.write(json.dumps({"event_id": eid, "detections": sorted(dets)}) + "\n")
    for rule, n in sorted(unmapped.items(), key=lambda kv: str(kv[0])):
        print("warning: rule %r is not in the mapping; %d alerts skipped" % (rule, n), file=sys.stderr)
    if no_id:
        print("warning: %d alerts carry no event id; skipped" % no_id, file=sys.stderr)
    print("%d events with detections" % len(preds), file=sys.stderr)


if __name__ == "__main__":
    main()
