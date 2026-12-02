"""Field report for the Splunk engine: events per sourcetype, and for a sample of each sourcetype's events, how many
carry the search-time fields the selected ESCU detections test. The fields are read exactly as the detections see
them (no `spath`), so the report shows what the installed add-ons add. Standard library only; run with `python3 -I`.

    SPLUNK_PASSWORD=... python3 -I extraction.py --base-url https://127.0.0.1:18089 --index IDX --out extraction.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunk_detections import Splunk  # noqa: E402

SAMPLE = 500
# Fields ESCU detections for each source test or group by. Raw vendor fields first, then add-on (CIM) fields.
KEY_FIELDS = {
    "aws:cloudtrail": ["eventName", "eventSource", "userIdentity.arn", "errorCode", "user_name", "user", "src",
                       "signature", "dest", "vendor_account", "vendor_region", "user_agent"],
    "OktaIM2:log": ["eventType", "outcome.result", "actor.alternateId", "user", "src", "src_ip", "action",
                    "signature", "app", "src_user_type"],
    "github:cloud:audit": ["action", "actor", "org", "repo", "user", "vendor_action", "command", "result"],
    "gws:reports:login": ["event.name", "event.type", "actor.email", "user", "user_name", "src_ip", "action",
                          "login_challenge_method"],
    "gws:reports:admin": ["event.name", "actor.email", "command", "user"],
    "google:gcp:pubsub:message": ["data.protoPayload.methodName", "data.resource.type", "src", "src_user"],
    "google:gcp:pubsub:audit:admin_activity": ["data.protoPayload.methodName", "data.resource.type", "src",
                                               "src_user", "user", "action"],
    "google:gcp:pubsub:audit:data_access": ["data.protoPayload.methodName", "src", "src_user", "user"],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="https://127.0.0.1:18089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--index", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    pw = os.environ.get("SPLUNK_PASSWORD") or sys.exit("extraction.py: SPLUNK_PASSWORD is not set")
    sp = Splunk(a.base_url, a.user, pw)
    rows, _ = sp.run(f"| tstats count where index={a.index} by sourcetype", 0, "now", 600)
    counts = {r["sourcetype"]: int(r["count"]) for r in rows}
    cov = {}
    for st, keys in KEY_FIELDS.items():
        if st not in counts:
            continue
        n = min(counts[st], SAMPLE)
        flds = " ".join(f'"{k}"' for k in keys)
        rows, _ = sp.run(f'search index={a.index} sourcetype="{st}" | head {SAMPLE} | fields {flds} '
                         f'| fieldsummary {flds}', 0, "now", 600)
        got = {r["field"]: int(float(r.get("count") or 0)) for r in rows}
        cov[st] = {"sample_events": n, "field_coverage_pct": {k: round(100.0 * got.get(k, 0) / n, 1) for k in keys}}
    tags, _ = sp.run(f"search index={a.index} tag=* | stats count by sourcetype tag", 0, "now", 600)
    out = {"events_by_sourcetype": counts, "total": sum(counts.values()), "field_coverage": cov,
           "tagged_events": [{k: r[k] for k in ("sourcetype", "tag", "count")} for r in tags]}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
