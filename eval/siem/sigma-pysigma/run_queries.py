"""Run pySigma-converted queries in a live SIEM and write alerts.jsonl for score.py.

    python3 -I run_queries.py elastic CONVERTED.json EVENTIDS_PY INDEX ALERTS.jsonl OUT.json
    python3 -I run_queries.py splunk  CONVERTED.json EVENTIDS_PY INDEX ALERTS.jsonl OUT.json

CONVERTED.json is a convert.py output (lucene__none.json or splunk__none.json). Standard library only.

Environment (credentials are read here and never printed or written):
  elastic: ES_URL, ES_USER (default elastic), ES_PASSWORD, ES_INSECURE=1 to skip TLS verification
  splunk:  SPLUNK_URL (management port, e.g. https://127.0.0.1:18089), SPLUNK_USER (default admin), SPLUNK_PASSWORD,
           SPLUNK_INSECURE=1 to skip TLS verification (the default for a local container's self-signed certificate)

What runs, per converted rule, over the whole night at once:
  elastic  the Lucene query as a Kibana custom query rule (language lucene) runs it: a `query_string` query with
           `analyze_wildcard: true`, over INDEX (the data streams ingest.py filled). The converted rules' own index
           list (sigma-cli's default, which includes `logs-*`) covers those data streams; INDEX only keeps other data in
           a shared cluster out.
  splunk   `search index=INDEX <converted SPL>`, the way a scheduled search over that index runs it.
Not reproduced: schedules and lookback windows, Kibana's per-run alert cap (max_signals 100) and alert suppression.
Every matching event is one alert at the rule's Sigma level, as in elastic/rules.py.

Each alert's event id comes from the stored original record (`event.original` in Elasticsearch, `_raw` in Splunk)
through eventids.py, never from the labels.
"""
import base64
import collections
import importlib.util
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

LEVELS = {"informational", "low", "medium", "high", "critical"}


class Client:
    def __init__(self, kind):
        self.kind = kind
        if kind == "elastic":
            self.base = os.environ["ES_URL"].rstrip("/")
            user, pw = os.environ.get("ES_USER", "elastic"), os.environ.get("ES_PASSWORD", "")
            insecure = os.environ.get("ES_INSECURE") == "1"
        else:
            self.base = os.environ.get("SPLUNK_URL", "https://127.0.0.1:18089").rstrip("/")
            user, pw = os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", "")
            insecure = os.environ.get("SPLUNK_INSECURE", "1") == "1"
        self.auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() if pw else None
        self.ctx = ssl.create_default_context()
        if insecure:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def request(self, method, path, body=None, ctype="application/json"):
        req = urllib.request.Request(self.base + path, data=body, method=method)
        if self.auth:
            req.add_header("Authorization", self.auth)
        if body is not None:
            req.add_header("Content-Type", ctype)
        try:
            return urllib.request.urlopen(req, timeout=900, context=self.ctx), None
        except urllib.error.HTTPError as e:
            return None, f"HTTP {e.code}: {e.read().decode(errors='replace')[:400]}"
        except urllib.error.URLError as e:
            return None, f"connection: {e.reason}"


def es_search(c, index, query):
    """All hits of one Lucene query: (originals, total, error). Paged with search_after on _shard_doc, through a
    point in time, so no rule is cut at 10,000 hits."""
    r, err = c.request("POST", f"/{index}/_pit?keep_alive=2m", b"")
    if err:
        return None, 0, err
    pit = json.load(r)["id"]
    out, after, total = [], None, None
    try:
        while True:
            body = {"size": 5000, "track_total_hits": True, "_source": ["event.original"],
                    "pit": {"id": pit, "keep_alive": "2m"}, "sort": [{"_shard_doc": "asc"}],
                    "query": {"bool": {"filter": [{"query_string": {"query": query, "analyze_wildcard": True}}]}}}
            if after:
                body["search_after"] = after
            r, err = c.request("POST", "/_search", json.dumps(body).encode())
            if err:
                return None, 0, err
            res = json.load(r)
            if total is None:
                total = res["hits"]["total"]["value"]
            hits = res["hits"]["hits"]
            out += [((h.get("_source") or {}).get("event") or {}).get("original") for h in hits]
            if len(hits) < 5000:
                break
            after = hits[-1]["sort"]
    finally:
        c.request("DELETE", "/_pit", json.dumps({"id": pit}).encode())
    return out, total, None


LUCENE_FIELD = re.compile(r'(?:^|[\s(])((?:[^\s():"\\]|\\.)+):((?:[^\s()"\\]|\\.)*)')


def lucene_fields(query):
    """Field names a Lucene query tests, with `_exists_:x` read as x."""
    out = set()
    for m in LUCENE_FIELD.finditer(query):
        name = re.sub(r"\\(.)", r"\1", m.group(1))
        if name == "_exists_":
            name = re.sub(r"\\(.)", r"\1", m.group(2))
        if name:
            out.add(name)
    return out


def es_field_presence(c, index, fields):
    """Documents per field name in INDEX (an `exists` query): shows whether a rule could match at all."""
    out = {}
    for f in sorted(fields):
        r, err = c.request("POST", f"/{index}/_count", json.dumps({"query": {"exists": {"field": f}}}).encode())
        out[f] = json.load(r)["count"] if not err else err
    return out


def splunk_spl(index, query):
    """The search a scheduled search over INDEX runs for one converted query, returning the raw records."""
    q = query.strip()
    if q.startswith("|"):
        return q
    return f"search index={index} {q} | fields _raw"


def splunk_search(c, index, query):
    spl = splunk_spl(index, query)
    body = urllib.parse.urlencode({"search": spl, "output_mode": "json", "earliest_time": "0",
                                   "latest_time": "4102444800"}).encode()
    r, err = c.request("POST", "/services/search/jobs/export", body, "application/x-www-form-urlencoded")
    if err:
        return None, 0, err
    out, msgs = [], []
    for line in r:
        if not line.strip():
            continue
        d = json.loads(line)
        if "result" in d:
            out.append(d["result"].get("_raw"))
        for m in d.get("messages") or []:
            if m.get("type") in ("FATAL", "ERROR"):
                msgs.append(m.get("text", ""))
    if msgs and not out:
        return None, 0, "; ".join(msgs)[:400]
    return out, len(out), None


def main(argv):
    if len(argv) != 7:
        sys.exit(__doc__)
    kind, conv_path, eventids_py, index, alerts_path, out_path = argv[1:]
    if kind not in ("elastic", "splunk"):
        sys.exit("run_queries.py: first argument is elastic or splunk")
    spec = importlib.util.spec_from_file_location("eventids", eventids_py)
    eventids = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(eventids)
    c = Client(kind)
    rows = json.load(open(conv_path, encoding="utf-8"))
    report = {"siem": kind, "index": index, "rules_in_file": len(rows),
              "status": dict(collections.Counter(r["status"] for r in rows)),
              "run": 0, "fired": 0, "alerts": 0, "errors": [], "unmapped_hits": 0, "per_rule": []}
    t0 = time.time()
    n_alert = 0
    with open(alerts_path, "w", encoding="utf-8") as out:
        for r in rows:
            if r["status"] != "converted":
                continue
            level = r.get("level") if r.get("level") in LEVELS else "informational"
            hits = 0
            t1 = time.time()
            for q in r["queries"]:
                originals, total, err = (es_search if kind == "elastic" else splunk_search)(c, index, q)
                if err:
                    report["errors"].append({"rule": r["title"], "repo": r["repo"], "path": r["path"], "error": err})
                    continue
                for orig in originals:
                    eid = None
                    if orig:
                        try:
                            eid = eventids.event_id(json.loads(orig))
                        except ValueError:
                            eid = None
                    if eid is None:
                        report["unmapped_hits"] += 1
                        continue
                    n_alert += 1
                    hits += 1
                    out.write(json.dumps({"alert": f"{kind}-{n_alert}", "rule": r["title"], "rule_id": r["id"],
                                          "repo": r["repo"], "level": level, "event_id": eid}) + "\n")
            report["run"] += 1
            report["fired"] += 1 if hits else 0
            report["per_rule"].append({"title": r["title"], "repo": r["repo"], "path": r["path"], "level": level,
                                       "hits": hits, "seconds": round(time.time() - t1, 3)})
    if kind == "elastic":
        used = collections.Counter(f for r in rows if r["status"] == "converted" for q in r["queries"]
                                   for f in lucene_fields(q))
        pres = es_field_presence(c, index, used)
        report["field_presence"] = {f: {"rules": used[f], "documents": pres[f]} for f in sorted(used, key=lambda f: -used[f])}
    report["alerts"] = n_alert
    report["seconds"] = round(time.time() - t0, 2)
    json.dump(report, open(out_path, "w", encoding="utf-8"), indent=1)
    print(f"run_queries: {kind}: {report['run']} rules run, {report['fired']} fired, {n_alert} alerts, "
          f"{len(report['errors'])} errors, {report['unmapped_hits']} hits without a source record", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
