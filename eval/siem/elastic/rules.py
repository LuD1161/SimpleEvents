"""FALLBACK ONLY (engine.sh mode `emulated`): an emulation of Elastic's prebuilt rules, not Elastic's detection
engine. The headline mode runs the rules in Kibana (setup.py, detect.py). This script runs the prebuilt rules' queries
itself over the data streams ingest.py filled, and writes alerts.jsonl.

    python3 -I rules.py RULES_ZIP EVENTIDS_PY NAMESPACE ALERTS.jsonl OUT.json

Reads ES_URL, ES_USER (default elastic), ES_PASSWORD and ES_INSECURE=1 from the environment. Standard library only.

What runs:
- Every rule in the pinned security_detection_engine package (latest version of each rule id) whose index patterns
  match one of the SimpleEvents data streams (`logs-aws.cloudtrail-<ns>`, `logs-okta.system-<ns>`, ...).
- Rule types `query` (KQL or Lucene) and `eql` are evaluated, once, over the whole night. The rule's `filters` are
  applied. KQL is translated to Elasticsearch query DSL here (field:value as `match`, quoted values as
  `match_phrase`, wildcards as `wildcard`, `field:*` as `exists`, ranges, and/or/not, nested groups); a rule whose
  query this translator cannot read is reported as an error, not silently dropped.
- Not evaluated, and listed with counts in OUT.json: `new_terms` (needs the rule's history window of earlier data),
  `threshold`, `threat_match`, `machine_learning` and `esql` rules. The Kibana rule scheduler's per-run alert cap
  (`max_signals`), lookback windows, `severity_mapping` overrides and alert suppression are not reproduced: every
  matching event raises an alert at the rule's base severity.

Each alert's event id comes from `event.original` (kept by the `preserve_original_event` tag at ingest) through
eventids.py, never from the labels.
"""
import base64
import collections
import fnmatch
import importlib.util
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import zipfile

DATASETS = ["aws.cloudtrail", "okta.system", "gcp.audit", "github.audit", "google_workspace.login",
            "google_workspace.admin"]
EVALUATED = {"query", "eql"}


class ES:
    def __init__(self):
        self.base = os.environ["ES_URL"].rstrip("/")
        user = os.environ.get("ES_USER", "elastic")
        pw = os.environ.get("ES_PASSWORD", "")
        self.auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() if pw else None
        self.ctx = ssl.create_default_context()
        if os.environ.get("ES_INSECURE") == "1":
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if self.auth:
            req.add_header("Authorization", self.auth)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=600, context=self.ctx) as r:
                return json.load(r), None
        except urllib.error.HTTPError as e:
            return None, f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}"


# ---- KQL to query DSL ----------------------------------------------------------------------------------------

class KQLError(Exception):
    pass


TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<op><=|>=|<|>|:|\(|\)|\{|\})|(?P<word>(?:[^\s"\\():<>{}]|\\.)+))')


def tokenize(q):
    out, pos = [], 0
    while pos < len(q):
        m = TOKEN.match(q, pos)
        if not m:
            if q[pos:].strip():
                raise KQLError(f"cannot read at {pos}: {q[pos:pos + 30]!r}")
            break
        pos = m.end()
        if m.group("str") is not None:
            out.append(("str", re.sub(r"\\(.)", r"\1", m.group("str")[1:-1])))
        elif m.group("op"):
            out.append(("op", m.group("op")))
        elif m.group("word") is not None:
            w = m.group("word")
            if w.lower() in ("and", "or", "not"):
                out.append(("kw", w.lower()))
            else:
                out.append(("word", w))
    return out


class KQL:
    def __init__(self, q):
        self.t = tokenize(q)
        self.i = 0

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else (None, None)

    def take(self, kind=None, val=None):
        tok = self.peek()
        if kind and tok[0] != kind or val and tok[1] != val:
            raise KQLError(f"expected {val or kind}, got {tok}")
        self.i += 1
        return tok

    def parse(self):
        e = self.or_expr(None)
        if self.i != len(self.t):
            raise KQLError(f"trailing tokens at {self.peek()}")
        return e

    def or_expr(self, field):
        parts = [self.and_expr(field)]
        while self.peek() == ("kw", "or"):
            self.take()
            parts.append(self.and_expr(field))
        return parts[0] if len(parts) == 1 else {"bool": {"should": parts, "minimum_should_match": 1}}

    def and_expr(self, field):
        parts = [self.not_expr(field)]
        while self.peek() == ("kw", "and"):
            self.take()
            parts.append(self.not_expr(field))
        return parts[0] if len(parts) == 1 else {"bool": {"filter": parts}}

    def not_expr(self, field):
        if self.peek() == ("kw", "not"):
            self.take()
            return {"bool": {"must_not": [self.not_expr(field)]}}
        return self.primary(field)

    def primary(self, field):
        tok = self.peek()
        if tok == ("op", "("):
            self.take()
            e = self.or_expr(field)
            self.take("op", ")")
            return e
        if field is not None:
            return self.value(field)
        name = self.take("word")[1]
        op = self.peek()
        if op == ("op", ":"):
            self.take()
            if self.peek() == ("op", "{"):
                self.take()
                e = self.or_expr_prefixed(name)
                self.take("op", "}")
                return e
            return self.primary(name)
        if op[0] == "op" and op[1] in ("<", ">", "<=", ">="):
            self.take()
            v = self.take()[1]
            rng = {"<": "lt", ">": "gt", "<=": "lte", ">=": "gte"}[op[1]]
            return {"range": {name: {rng: v}}}
        raise KQLError(f"free-text term {name!r} is not supported")

    def or_expr_prefixed(self, prefix):
        # Nested field group: inner field names are relative to the prefix.
        start = self.i
        for j in range(start, len(self.t)):
            k, v = self.t[j]
            if k == "word" and j + 1 < len(self.t) and self.t[j + 1][0] == "op" and self.t[j + 1][1] in (":", "<", ">", "<=", ">="):
                self.t[j] = ("word", f"{prefix}.{v}")
            if self.t[j] == ("op", "}"):
                break
        return self.or_expr(None)

    def value(self, field):
        kind, v = self.take()
        if kind == "str":
            return {"match_phrase": {field: v}}
        if kind != "word":
            raise KQLError(f"expected a value for {field}, got {v!r}")
        if v == "*":
            return {"exists": {"field": field}}
        if "*" in field:
            return {"query_string": {"fields": [field], "query": v, "lenient": True}}
        raw = re.sub(r"\\(.)", r"\1", v)
        if re.search(r"(?<!\\)\*", v):
            return {"wildcard": {field: {"value": raw}}}
        return {"match": {field: {"query": raw, "lenient": True}}}


def kql_to_dsl(q):
    return KQL(q).parse()


# ---- rules ---------------------------------------------------------------------------------------------------

def load_rules(zpath):
    zf = zipfile.ZipFile(zpath)
    latest = {}
    for n in zf.namelist():
        if "/kibana/security_rule/" not in n or not n.endswith(".json"):
            continue
        doc = json.loads(zf.read(n))
        a = doc.get("attributes") or doc
        rid = a.get("rule_id")
        if rid and (rid not in latest or a.get("version", 0) > latest[rid].get("version", 0)):
            latest[rid] = a
    return list(latest.values())


def filters_dsl(rule):
    must, must_not = [], []
    for f in rule.get("filters") or []:
        meta = f.get("meta") or {}
        if meta.get("disabled"):
            continue
        q = f.get("query") or {k: v for k, v in f.items() if k not in ("meta", "$state")}
        (must_not if meta.get("negate") else must).append(q)
    return must, must_not


def main(argv):
    if len(argv) != 6:
        sys.exit(__doc__)
    rules_zip, eventids_py, ns, alerts_path, out_path = argv[1:]
    spec = importlib.util.spec_from_file_location("eventids", eventids_py)
    eventids = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(eventids)
    es = ES()
    streams = [f"logs-{d}-{ns}" for d in DATASETS]
    t0 = time.time()

    rules = load_rules(rules_zip)
    relevant = []
    for r in rules:
        pats = r.get("index") or []
        targets = [s for s in streams if any(fnmatch.fnmatch(s, p) for p in pats)]
        if targets:
            relevant.append((r, targets))
    by_type = collections.Counter(r.get("type") for r, _ in relevant)
    report = {"rules_in_package": len(rules), "rules_for_these_sources": len(relevant),
              "by_type": dict(by_type), "evaluated": 0, "not_evaluated": {}, "errors": [],
              "fired": 0, "truncated": [], "missing_original": 0}
    out = open(alerts_path, "w", encoding="utf-8")
    n_alert = 0

    def emit(rule, hits_sources):
        nonlocal n_alert
        n_alert += 1
        for src in hits_sources:
            orig = ((src or {}).get("event") or {}).get("original")
            eid = None
            if orig:
                try:
                    eid = eventids.event_id(json.loads(orig))
                except ValueError:
                    eid = None
            if eid is None:
                report["missing_original"] += 1
                continue
            out.write(json.dumps({"alert": f"elastic-{n_alert}", "rule": rule["name"], "rule_id": rule["rule_id"],
                                  "level": rule.get("severity", "low"), "event_id": eid}) + "\n")

    for rule, targets in sorted(relevant, key=lambda x: x[0]["name"]):
        typ = rule.get("type")
        if typ not in EVALUATED:
            report["not_evaluated"].setdefault(typ, []).append(rule["name"])
            continue
        index = ",".join(targets)
        fired = 0
        try:
            if typ == "query":
                lang = rule.get("language", "kuery")
                q = rule.get("query") or "*"
                if lang == "kuery":
                    base = kql_to_dsl(q) if q.strip() not in ("", "*") else {"match_all": {}}
                elif lang == "lucene":
                    base = {"query_string": {"query": q}}
                else:
                    raise KQLError(f"language {lang}")
                must, must_not = filters_dsl(rule)
                body = {"size": 10000, "track_total_hits": True, "_source": ["event.original"],
                        "query": {"bool": {"filter": [base] + must, "must_not": must_not}}}
                res, err = es.call("POST", f"/{index}/_search?ignore_unavailable=true", body)
                if err:
                    raise KQLError(err)
                total = res["hits"]["total"]["value"]
                if total > len(res["hits"]["hits"]):
                    report["truncated"].append(rule["name"])
                for h in res["hits"]["hits"]:
                    emit(rule, [h.get("_source")])
                    fired += 1
            else:
                body = {"query": rule["query"], "size": 10000, "fetch_size": 1000,
                        "filter_path": "hits.events._source.event.original,hits.sequences.events._source.event.original,hits.total"}
                fp = body.pop("filter_path")
                must, must_not = filters_dsl(rule)
                if must or must_not:
                    body["filter"] = {"bool": {"filter": must, "must_not": must_not}}
                res, err = es.call("POST", f"/{index}/_eql/search?ignore_unavailable=true&filter_path={fp}", body)
                if err:
                    raise KQLError(err)
                hits = (res or {}).get("hits") or {}
                for ev in hits.get("events") or []:
                    emit(rule, [ev.get("_source")])
                    fired += 1
                for seq in hits.get("sequences") or []:
                    emit(rule, [ev.get("_source") for ev in seq.get("events") or []])
                    fired += 1
        except KQLError as e:
            report["errors"].append({"rule": rule["name"], "type": typ, "error": str(e)[:300]})
            continue
        report["evaluated"] += 1
        if fired:
            report["fired"] += 1
    out.close()
    report["not_evaluated"] = {k: {"count": len(v), "rules": sorted(v)} for k, v in report["not_evaluated"].items()}
    report["alerts"] = n_alert
    report["seconds"] = round(time.time() - t0, 2)
    json.dump(report, open(out_path, "w", encoding="utf-8"), indent=1)
    ne = sum(v["count"] for v in report["not_evaluated"].values())
    print(f"rules: {len(relevant)} rules for these sources; {report['evaluated']} evaluated, {report['fired']} fired, "
          f"{n_alert} alerts; {len(report['errors'])} errors; {ne} not evaluated by type "
          f"({', '.join(k + ' ' + str(v['count']) for k, v in report['not_evaluated'].items())})", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
