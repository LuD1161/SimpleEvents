"""Deliver the night's vendor records to Splunk the way each Splunkbase add-on's input delivers them.
Standard library only; run with `python3 -I`.

    SPLUNK_HEC_TOKEN=... python3 -I addon_inputs.py --events EVENTS.jsonl --index IDX --hec URL --report OUT.json

We cannot run the add-ons' modular inputs: they poll the vendors' APIs (S3/SQS, Okta, GitHub, Google), and the night
is a file. So this script does what each input does with an API answer, record by record, and sends the result to
Splunk's HTTP Event Collector (HEC) with the sourcetype the input sets and the event time the add-on's props.conf
extracts. Each rule below cites the add-on code it follows. The add-on file and line numbers were read from copies of
Splunk_TA_Google_Workspace 3.0.4 and Splunk_TA_google-cloudplatform 4.7.3 (see README, "Ingest"); recheck them against
the pinned add-on versions in pins.env when you have those packages.

  AWS CloudTrail   Splunk_TA_aws, SQS-based S3 input: every element of a CloudTrail log file's Records[] becomes one
                   event, sourcetype aws:cloudtrail. SimpleEvents already writes one Records[] element per line.
                   Time: eventTime (props.conf [aws:cloudtrail] TIME_PREFIX = "eventTime").
  Okta             Splunk_TA_okta_identity_cloud, Okta logs input: one System Log event per Splunk event, sourcetype
                   OktaIM2:log. Time: published (props.conf [OktaIM2:log] TIME_PREFIX = "published").
  GitHub           Splunk_TA_github, audit log input: one audit log entry per Splunk event, sourcetype
                   github:cloud:audit. Time: created_at or @timestamp (props.conf [github:cloud:audit]).
  Workspace        Splunk_TA_Google_Workspace, activity report input: each activity is split into one event per
                   element of events[], with `event` (singular) holding that element and every other top-level key
                   copied (bin/gws_preprocess.py:9-42, split_events); sourcetype gws:reports:<applicationName>
                   (bin/gws_runner.py:569); the record is json.dumps(raw_event, ensure_ascii=False)
                   (bin/gws_runner.py:578-581). Time: id.time, which split_events puts first so Splunk's timestamp
                   lookahead finds it (bin/gws_preprocess.py:28-36).
  Google Cloud     Splunk_TA_google-cloudplatform, Pub/Sub input: each Pub/Sub message becomes
                   {"publish_time": <epoch seconds>, "data": <decoded LogEntry>, "attributes": {...}}
                   (bin/.../pubsub.py:79-129, _render), sourcetype google:gcp:pubsub:message (pubsub.py:472). A Cloud
                   Logging sink publishes one LogEntry per message, with the attribute
                   logging.googleapis.com/timestamp. publish_time is taken from receiveTimestamp, the closest field
                   the record carries. Time: data.timestamp (props.conf [google:gcp:pubsub:message] TIME_PREFIX =
                   "timestamp"). With the add-on installed, its index-time transforms then rename the sourcetype to
                   google:gcp:pubsub:audit:<log> (transforms.conf gcp_pubsub_*_sourcetype); that happens inside
                   Splunk, not here.

Records whose shape matches none of these are counted and not sent. The report lists events and bytes per sourcetype.
"""
import argparse
import datetime
import json
import os
import sys
import time
import urllib.request


def iso_epoch(s):
    s = s.replace("Z", "+00:00")
    return datetime.datetime.fromisoformat(s).timestamp()


def deliveries(rec):
    """Yield (sourcetype, event_time, record) for one vendor record, as the add-on's input would index it."""
    if "eventID" in rec and "eventSource" in rec:
        yield "aws:cloudtrail", iso_epoch(rec["eventTime"]), rec
    elif "uuid" in rec and "eventType" in rec:
        yield "OktaIM2:log", iso_epoch(rec["published"]), rec
    elif "_document_id" in rec:
        t = rec.get("created_at", rec.get("@timestamp"))
        yield "github:cloud:audit", (t / 1000.0 if isinstance(t, (int, float)) else iso_epoch(t)), rec
    elif rec.get("kind") == "admin#reports#activity":
        # gws_preprocess.split_events: id first, then every other key except events and id, then event.
        app = (rec.get("id") or {}).get("applicationName", "unknown")
        t = iso_epoch(rec["id"]["time"])
        for ev in rec.get("events") or []:
            raw = {"id": rec.get("id")}
            for k, v in rec.items():
                if k not in ("events", "id") and v is not None:
                    raw[k] = v
            raw["event"] = ev
            yield f"gws:reports:{app}", t, raw
    elif "insertId" in rec and "logName" in rec:
        pt = rec.get("receiveTimestamp") or rec.get("timestamp")
        msg = {"publish_time": iso_epoch(pt), "data": rec,
               "attributes": {"logging.googleapis.com/timestamp": rec.get("timestamp")}}
        yield "google:gcp:pubsub:message", iso_epoch(rec["timestamp"]), msg


def post(url, token, body, tries=5):
    for i in range(tries):
        req = urllib.request.Request(url, data=body, method="POST")
        req.add_header("Authorization", "Splunk " + token)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                ans = json.loads(r.read() or b"{}")
            if ans.get("code") == 0:
                return i
            raise RuntimeError(f"HEC answered {ans}")
        except Exception:
            if i == tries - 1:
                raise
            time.sleep(1 + i)
    return tries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--index", required=True)
    ap.add_argument("--hec", required=True, help="http://127.0.0.1:PORT/services/collector/event")
    ap.add_argument("--report", required=True)
    ap.add_argument("--batch", type=int, default=500)
    a = ap.parse_args()
    token = os.environ.get("SPLUNK_HEC_TOKEN")
    if not token:
        sys.exit("addon_inputs.py: SPLUNK_HEC_TOKEN is not set")
    per_st, unknown, requests, retries, n_in = {}, 0, 0, 0, 0
    buf, t0 = [], time.time()

    def flush():
        nonlocal buf, requests, retries
        if buf:
            retries += post(a.hec, token, "".join(buf).encode())
            requests += 1
            buf = []

    with open(a.events, encoding="utf-8") as f:
        for line in f:
            n_in += 1
            rec = json.loads(line)
            out = list(deliveries(rec))
            if not out:
                unknown += 1
                continue
            for st, t, raw in out:
                body = json.dumps(raw, ensure_ascii=False, separators=(", ", ": "))
                env = {"time": round(t, 3), "index": a.index, "sourcetype": st, "source": "simple-events",
                       "host": "simple-events", "event": body}
                buf.append(json.dumps(env))
                s = per_st.setdefault(st, {"events": 0, "bytes": 0})
                s["events"] += 1
                s["bytes"] += len(body.encode())
                if len(buf) >= a.batch:
                    flush()
    flush()
    rep = {"records_read": n_in, "records_of_unknown_shape": unknown,
           "events_sent": sum(s["events"] for s in per_st.values()), "per_sourcetype": per_st,
           "hec_requests": requests, "hec_retries": retries, "seconds": round(time.time() - t0, 2)}
    with open(a.report, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1)
    print(f"addon_inputs: {rep['events_sent']} events from {n_in} records in {requests} HEC requests "
          f"({unknown} of unknown shape)", file=sys.stderr)


if __name__ == "__main__":
    main()
