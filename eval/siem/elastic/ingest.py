"""Load one SimpleEvents night into Elasticsearch through Elastic's own integration pipelines.

    python3 -I ingest.py [--fleet] [--append] PKG_DIR EVENTS NAMESPACE OUT.json

--fleet: the packages were installed by Fleet (setup.py), so this script installs no pipeline or template; it only
sends the documents (as the agent's input would) and then sets event.ingested to @timestamp (see below).
Without --fleet (the `emulated` fallback mode), this script installs the pipelines and templates itself, as below.
--append: do not delete the data streams first (used to add the night after the history weeks).

Reads ES_URL, ES_USER (default elastic), ES_PASSWORD and ES_INSECURE=1 (skip TLS verification) from the environment.
Standard library only.

For each source, this does what a Fleet install of the pinned integration package does, minus the agent:
1. Installs the data stream's ingest pipelines from the package archive, rendering `{{ IngestPipeline "x" }}`
   references to the installed names.
2. Creates an index template for `logs-<dataset>-<NAMESPACE>` with the package's field mappings (from
   `data_stream/<ds>/fields/*.yml`, including the constant `event.dataset` and `event.module` values), composed with
   Elasticsearch's built-in `logs@settings`, `logs@mappings` and `ecs@mappings`, and the package pipeline as default.
3. Sends each record the way the integration's input would hand it to the pipeline:
   - every record becomes one document whose `message` is the record serialised as a JSON string;
   - AWS CloudTrail (aws-s3 input, `expand_event_list_from_field: Records`), Okta System Log and GitHub audit log
     (httpjson, response body is an array: one event per element) and GCP audit (gcp-pubsub, one LogEntry per
     message): one record, one document. The gcp-pubsub input also adds `_conf.keep_json` (package default false).
   - Google Workspace (httpjson, `response.split` on `body.items`, then on `body.events` with `keep_parent: true`):
     one document per entry of the activity's `events` list, carrying the parent activity with `events` replaced
     by that single entry.
   - every document carries what Elastic Agent adds to each event: `data_stream.type|dataset|namespace` and
     `event.dataset` (many rules filter on `event.dataset`);
   - every document carries the input's default `tags` from the data stream manifest (for example `forwarded`,
     `aws-cloudtrail`), as an integration policy left at its defaults does, and the tag `preserve_original_event`,
     the package option that keeps `event.original`. The detection step needs it to recover each alert's source
     record.

The namespace keeps these data streams apart from any others in the cluster. Existing data streams in that namespace
are deleted first, so a run always starts empty. Nothing outside `logs-*-<NAMESPACE>` and the `seeval-` prefixed
pipelines and templates is touched.

OUT.json records per data stream: documents sent, bulk rejections, documents the pipeline marked with
`error.message` (pipeline errors), exact duplicates dropped by the pipeline's fingerprint `_id`, the first error
messages, and timings.
"""
import base64
import collections
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
import zipfile

# (dataset, package key, data_stream folder) for each SimpleEvents source.
DATASETS = [
    ("aws.cloudtrail", "AWS_PKG", "cloudtrail"),
    ("okta.system", "OKTA_PKG", "system"),
    ("gcp.audit", "GCP_PKG", "audit"),
    ("github.audit", "GITHUB_PKG", "audit"),
    ("google_workspace.login", "GOOGLE_WORKSPACE_PKG", "login"),
    ("google_workspace.admin", "GOOGLE_WORKSPACE_PKG", "admin"),
]
PREFIX = "seeval-"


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

    def call(self, method, path, body=None, ctype="application/json", ok404=False):
        if body is not None and not isinstance(body, (bytes, str)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode("utf-8")
        req = urllib.request.Request(self.base + path, data=body, method=method)
        if self.auth:
            req.add_header("Authorization", self.auth)
        req.add_header("Content-Type", ctype)
        req.add_header("Accept", "application/json")
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=600, context=self.ctx) as r:
                    raw = r.read()
                break
            except urllib.error.HTTPError as e:
                if ok404 and e.code == 404:
                    return None
                if e.code in (429, 503) and attempt < 3:
                    time.sleep(10 * (attempt + 1))  # a busy cluster times out cluster-state updates; retry
                    continue
                raise SystemExit(f"elastic: {method} {path}: HTTP {e.code}: {e.read().decode(errors='replace')[:2000]}")
        return json.loads(raw) if raw.strip() else None


def load_pins(path):
    pins = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            pins[k] = v
    return pins


def yaml_via_es(es, texts):
    """Parse YAML lists with Elasticsearch's own YAML reader (the standard library has none): store them, in one
    request, as the `_meta` of a scratch pipeline, read it back as JSON and delete it. Elasticsearch detects YAML by
    the leading "---". texts maps a key to the YAML text; the result maps the key to the parsed list."""
    keys = sorted(texts)
    body = "---\nprocessors: []\n_meta:\n"
    for i, k in enumerate(keys):
        body += f"  f{i}:\n" + "\n".join("    " + l for l in texts[k].splitlines()) + "\n"
    pid = PREFIX + "yaml-scratch"
    es.call("PUT", f"/_ingest/pipeline/{pid}", body, ctype="application/yaml")
    r = es.call("GET", f"/_ingest/pipeline/{pid}")
    es.call("DELETE", f"/_ingest/pipeline/{pid}")
    meta = r[pid]["_meta"]
    return {k: meta.get(f"f{i}") or [] for i, k in enumerate(keys)}


def fields_to_mappings(fields, out):
    """Turn package field definitions into an Elasticsearch properties tree."""
    for f in fields:
        name = f.get("name")
        if not name:
            continue
        if f.get("external"):
            continue  # ECS fields: covered by the built-in ecs@mappings, as Fleet does
        node = out
        parts = name.split(".")
        for p in parts[:-1]:
            # A name defined both as a leaf and as a parent (it happens in package field files) cannot be both in
            # Elasticsearch; the parent wins, so its sub-fields keep their types.
            if p in node and "properties" not in node[p]:
                node[p] = {"properties": {}}
            node = node.setdefault(p, {"properties": {}})["properties"]
        leaf = parts[-1]
        t = f.get("type", "keyword")
        if t == "group":
            if leaf in node and "properties" not in node[leaf]:
                node[leaf] = {"properties": {}}
            sub = node.setdefault(leaf, {"properties": {}})["properties"]
            fields_to_mappings(f.get("fields") or [], sub)
            continue
        if t in ("object", "nested") and f.get("object_type"):
            continue  # dynamic objects: left to dynamic mapping
        m = {"type": t}
        if t == "constant_keyword" and "value" in f:
            m["value"] = f["value"]
        if t == "scaled_float":
            m["scaling_factor"] = f.get("scaling_factor", 1000)
        if t in ("object", "nested"):
            m = {"type": t} if t == "nested" else {"type": "object"}
        if t == "array" or "properties" in node.get(leaf, {}):
            continue
        node[leaf] = m


def render(text, main):
    return text.replace('{{ IngestPipeline "', main + "-").replace('" }}', "")


def classify(rec):
    if "eventSource" in rec and "eventID" in rec:
        return "aws.cloudtrail"
    if "uuid" in rec and "eventType" in rec:
        return "okta.system"
    if "insertId" in rec and "logName" in rec:
        return "gcp.audit"
    if "_document_id" in rec:
        return "github.audit"
    if rec.get("kind") == "admin#reports#activity":
        app = (rec.get("id") or {}).get("applicationName")
        return "google_workspace.login" if app == "login" else "google_workspace.admin"
    return None


# The input each data stream is read with (see the README's input table).
INPUTS = {"aws.cloudtrail": "aws-s3", "okta.system": "httpjson", "gcp.audit": "gcp-pubsub", "github.audit": "httpjson",
          "google_workspace.login": "httpjson", "google_workspace.admin": "httpjson"}


def default_tags(zf, pkg, folder, input_name):
    """The default of the `tags` variable of the given input in the data stream's manifest.yml: what an
    integration policy left at its defaults makes the agent add (for example forwarded, aws-cloudtrail). A small
    line reader: the manifests list one tag per line under `default:`."""
    text = zf.read(f"{pkg}/data_stream/{folder}/manifest.yml").decode("utf-8").splitlines()
    tags, in_input, in_tags, in_default = [], False, False, False
    for line in text:
        st = line.strip()
        if st.startswith("- input:"):
            in_input = st.split(":", 1)[1].strip() == input_name
            in_tags = in_default = False
            continue
        if not in_input:
            continue
        if st.startswith("- name:"):
            in_tags = st.split(":", 1)[1].strip() == "tags"
            in_default = False
            continue
        if in_tags and st == "default:":
            in_default = True
            continue
        if in_default:
            if st.startswith("- ") and ":" not in st:
                tags.append(st[2:].strip())
            else:
                in_default = False
    return tags


def documents(ds, rec, ns, extra_tags=()):
    tags = list(extra_tags) + ["preserve_original_event"]
    # Elastic Agent adds these to every event it ships: the data stream it goes to and event.dataset.
    agent = {"data_stream": {"type": "logs", "dataset": ds, "namespace": ns}, "event": {"dataset": ds}}
    if ds.startswith("google_workspace."):
        evs = rec.get("events") or []
        if not evs:
            return []
        out = []
        for ev in evs:
            child = dict(rec)
            child["events"] = ev
            out.append({"message": json.dumps(child, separators=(",", ":")), "tags": tags, **agent})
        return out
    doc = {"message": json.dumps(rec, separators=(",", ":")), "tags": tags, **agent}
    if ds == "gcp.audit":
        doc["_conf"] = {"keep_json": False}
    return [doc]


def main(argv):
    flags = {a for a in argv[1:] if a.startswith("--")}
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) != 4 or flags - {"--fleet", "--append"}:
        sys.exit(__doc__)
    fleet, append = "--fleet" in flags, "--append" in flags
    pkg_dir, events, ns, out_path = args
    pins = load_pins(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pins.env"))
    es = ES()
    report = {"namespace": ns, "datastreams": {}, "steps": [], "events": os.path.basename(events),
              "assets": "fleet" if fleet else "self-installed"}
    t0 = time.time()
    field_files = {}

    for ds, key, folder in DATASETS:
        stream = f"logs-{ds}-{ns}"
        if not append:
            es.call("DELETE", f"/_data_stream/{stream}", ok404=True)
        if fleet:
            # Fleet installed the package: its index template (logs-<dataset>-*) and ingest pipelines are in place,
            # and the data stream is created on the first write, as with a real agent.
            report["datastreams"][ds] = {"stream": stream, "package": pins[key], "pipelines": "installed by Fleet",
                                         "records": 0, "documents": 0, "duplicates_dropped": 0, "bulk_rejected": 0,
                                         "pipeline_errors": 0, "error_samples": []}
            continue
        pkg = pins[key]
        zf = zipfile.ZipFile(os.path.join(pkg_dir, pkg + ".zip"))
        ver = pkg.rsplit("-", 1)[1]
        main_pipeline = f"{PREFIX}logs-{ds}-{ver}"
        base = f"{pkg}/data_stream/{folder}/elasticsearch/ingest_pipeline/"
        names = []
        for n in sorted(zf.namelist()):
            if n.startswith(base) and (n.endswith(".yml") or n.endswith(".json")):
                stem = n[len(base):].rsplit(".", 1)[0]
                pid = main_pipeline if stem == "default" else f"{main_pipeline}-{stem}"
                ctype = "application/yaml" if n.endswith(".yml") else "application/json"
                es.call("PUT", f"/_ingest/pipeline/{pid}", render(zf.read(n).decode("utf-8"), main_pipeline), ctype)
                names.append(pid)
        fbase = f"{pkg}/data_stream/{folder}/fields/"
        field_files[ds] = {n: zf.read(n).decode("utf-8") for n in zf.namelist()
                           if n.startswith(fbase) and n.endswith(".yml")}
        report["datastreams"][ds] = {"stream": stream, "package": pkg, "pipelines": names, "records": 0,
                                     "documents": 0, "duplicates_dropped": 0, "bulk_rejected": 0, "pipeline_errors": 0,
                                     "error_samples": []}

    parsed = yaml_via_es(es, {f"{ds}|{n}": t for ds, files in field_files.items() for n, t in files.items()}) \
        if not fleet else {}
    for ds, key, folder in ([] if fleet else DATASETS):
        stream = f"logs-{ds}-{ns}"
        pkg = pins[key]
        main_pipeline = f"{PREFIX}logs-{ds}-{pkg.rsplit('-', 1)[1]}"
        props = {}
        for n in sorted(field_files[ds]):
            fields_to_mappings(parsed[f"{ds}|{n}"], props)
        tpl = {
            "index_patterns": [stream],
            "priority": 500,
            "data_stream": {},
            "composed_of": ["logs@mappings", "logs@settings", "ecs@mappings"],
            "template": {
                "settings": {"index": {"default_pipeline": main_pipeline, "number_of_replicas": 0,
                                       "mapping": {"total_fields": {"limit": 10000}}}},
                "mappings": {"properties": props},
            },
            "_meta": {"package": pkg, "managed_by": "simple-events eval/siem/elastic"},
        }
        es.call("PUT", f"/_index_template/{PREFIX}{ds}-{ns}", tpl)
        es.call("PUT", f"/_data_stream/{stream}")
    report["steps"].append({"step": "install", "seconds": round(time.time() - t0, 2)})

    tags_by_ds = {}
    for ds, key, folder in DATASETS:
        zf = zipfile.ZipFile(os.path.join(pkg_dir, pins[key] + ".zip"))
        tags_by_ds[ds] = default_tags(zf, pins[key], folder, INPUTS[ds])
    report["default_tags"] = tags_by_ds

    t1 = time.time()
    batches = collections.defaultdict(list)
    unknown = 0
    with open(events, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            ds = classify(rec)
            if ds is None:
                unknown += 1
                continue
            report["datastreams"][ds]["records"] += 1
            batches[ds].extend(documents(ds, rec, ns, tags_by_ds.get(ds, ())))
    report["unknown_records"] = unknown

    for ds, docs in batches.items():
        info = report["datastreams"][ds]
        stream = info["stream"]
        for i in range(0, len(docs), 2000):
            chunk = docs[i:i + 2000]
            body = "".join('{"create":{}}\n' + json.dumps(d) + "\n" for d in chunk)
            r = es.call("POST", f"/{stream}/_bulk", body, ctype="application/x-ndjson")
            info["documents"] += len(chunk)
            for it in r.get("items", []):
                err = it.get("create", {}).get("error")
                if err and err.get("type") == "version_conflict_engine_exception":
                    # The pipeline sets _id from a fingerprint of the record, so an exact duplicate delivery
                    # is dropped here, as it would be in a real deployment.
                    info["duplicates_dropped"] += 1
                elif err:
                    info["bulk_rejected"] += 1
                    if len(info["error_samples"]) < 5:
                        info["error_samples"].append(f"bulk: {err.get('type')}: {str(err.get('reason'))[:200]}")
        es.call("POST", f"/{stream}/_refresh")
    report["steps"].append({"step": "bulk", "seconds": round(time.time() - t1, 2)})

    if fleet:
        # Replay correction, not vendor behaviour. Fleet's final pipeline stamps event.ingested with the time of
        # indexing, which is today, while the records are from a past week. 219 of the prebuilt rules for these
        # sources search on event.ingested (timestamp_override), so a rule run over the past week would see nothing.
        # In a live deployment event.ingested is the arrival time, seconds to minutes after @timestamp. Here it is
        # set to @timestamp (zero delivery delay). No other field is changed.
        t2 = time.time()
        fixed = 0
        # An update re-runs the index's default and final pipelines, which would parse the parsed document a second
        # time and stamp event.ingested again, so both are switched off on the backing indices for the update and
        # restored right after.
        for ds in batches:
            stream = report["datastreams"][ds]["stream"]
            backing = [i["index_name"] for i in es.call("GET", f"/_data_stream/{stream}")["data_streams"][0]["indices"]]
            saved = {}
            for ix in backing:
                st = es.call("GET", f"/{ix}/_settings/index.default_pipeline,index.final_pipeline")[ix]["settings"]["index"]
                saved[ix] = {"index.default_pipeline": st.get("default_pipeline"),
                             "index.final_pipeline": st.get("final_pipeline")}
                es.call("PUT", f"/{ix}/_settings", {"index.default_pipeline": "_none", "index.final_pipeline": "_none"})
            try:
                r = es.call("POST", f"/{stream}/_update_by_query?refresh=true&conflicts=proceed&wait_for_completion=true",
                            {"query": {"exists": {"field": "@timestamp"}},
                             "script": {"lang": "painless", "source":
                                        "if (ctx._source.event == null) { ctx._source.event = [:]; } "
                                        "ctx._source.event.ingested = ctx._source['@timestamp'];"}})
            finally:
                for ix, st in saved.items():
                    es.call("PUT", f"/{ix}/_settings", st)
            fixed += r.get("updated", 0)
            report["datastreams"][ds]["event_ingested_set_to_timestamp"] = r.get("updated", 0)
        report["steps"].append({"step": "event.ingested := @timestamp", "documents": fixed,
                                "seconds": round(time.time() - t2, 2)})

    for ds, info in report["datastreams"].items():
        stream = info["stream"]
        q = {"size": 5, "track_total_hits": True, "_source": ["error.message"],
             "query": {"exists": {"field": "error.message"}}}
        r = es.call("POST", f"/{stream}/_search", q, ok404=True)
        if r is None:  # no record of this source in the file, so the data stream was never created
            info["indexed"] = 0
            continue
        info["pipeline_errors"] = r["hits"]["total"]["value"]
        for h in r["hits"]["hits"]:
            msg = (h["_source"].get("error") or {}).get("message")
            if len(info["error_samples"]) < 5:
                info["error_samples"].append(f"pipeline: {json.dumps(msg)[:300]}")
        info["indexed"] = es.call("GET", f"/{stream}/_count")["count"]

    report["seconds"] = round(time.time() - t0, 2)
    json.dump(report, open(out_path, "w", encoding="utf-8"), indent=1)
    for ds, info in report["datastreams"].items():
        print(f"ingest: {ds}: {info['records']} records, {info['documents']} documents, "
              f"{info['indexed']} indexed, {info['duplicates_dropped']} duplicates dropped, {info['bulk_rejected']} rejected, "
              f"{info['pipeline_errors']} pipeline errors", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
