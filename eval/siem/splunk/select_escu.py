"""Select the ESCU saved searches the Splunk engine enables, from the released ESCU app (DA-ESS-ContentUpdate).
Standard library only; run with `python3 -I`.

    python3 -I select_escu.py --app DIR/DA-ESS-ContentUpdate --out escu_selected.json

Selection rule. A detection is selected when its data source is one of the five vendors SimpleEvents generates (AWS
CloudTrail, Okta System Log, GitHub audit log, Google Workspace Reports, Google Cloud audit logs). The data source is
read two ways, and either is enough:
  - the data-source macros the search uses after full macro expansion (macros whose description in the app says
    "customer specific splunk configurations"), so detections that reach a vendor through helper macros count;
  - the `data_source` names in the detection's annotations, so detections that read CIM data models (`| tstats`) and
    name a vendor as their source count.
A selected detection is excluded only for a reason recorded in EXCLUDE below (the data it needs is a different log
type that SimpleEvents does not generate, or it needs a paid app). Every exclusion is written to the output with its
reason.

Support searches. ESCU ships baseline searches (no annotations) that fill lookups some detections read, such as the
"Previously Seen Cloud ..." lookups. A team enables those together with the detections, so every support search whose
output lookup or KV store collection is read by a selected detection is selected too, with its own schedule.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splconf import parse_conf, expand_macros, macro_names  # noqa: E402

VENDOR = re.compile(r"cloudtrail|okta|github|\bgws_|gsuite|google|gcp", re.I)
VENDOR_DS = re.compile(r"^(AWS CloudTrail|ASL AWS CloudTrail|Okta|GitHub|Google Workspace|G Suite|Google Cloud|GCP)",
                       re.I)

# Exclusions, matched in order against the detection; the first match wins. Each needs a reason a reader can check.
EXCLUDE = [
    ("macro", "amazon_security_lake",
     "reads Amazon Security Lake (OCSF) records; SimpleEvents generates native CloudTrail records, not OCSF"),
    ("data_source", "AWS Bedrock",
     "reads Bedrock model invocation logs, which SimpleEvents does not generate"),
    ("macro", "aws_cloudwatchlogs_eks", "reads EKS audit logs, which SimpleEvents does not generate"),
    ("macro", "aws_s3_accesslogs", "reads S3 server access logs, which SimpleEvents does not generate"),
    ("macro", "aws_securityhub_finding", "reads Security Hub findings, which SimpleEvents does not generate"),
    ("data_source", "AWS Cloudfront", "reads CloudFront logs (Web data model), which SimpleEvents does not generate"),
    ("data_source", "AWS CloudWatchLogs VPCflow",
     "reads VPC flow logs (Network_Traffic data model), which SimpleEvents does not generate"),
    ("macro", "gsuite_gmail", "reads Gmail logs exported to BigQuery, which SimpleEvents does not generate"),
    ("macro", "gsuite_drive",
     "reads Workspace Drive activity; the night has Workspace login and admin activity only"),
    ("macro", "gsuite_calendar",
     "reads Workspace Calendar activity; the night has Workspace login and admin activity only"),
    ("name", "Detect GCP Storage access from a new IP",
     "parses Cloud Storage usage logs (CSV, `multikv`), a different log type from the Cloud Audit Logs SimpleEvents "
     "generates"),
    ("name", "GCP Kubernetes cluster pod scan detection",
     "reads GKE audit logs (category=kube-audit), which SimpleEvents does not generate"),
    ("type", "Correlation",
     "a risk correlation over the Risk data model, which only Splunk Enterprise Security (paid) fills"),
]

TRANSFORMING = {"stats", "tstats", "chart", "timechart", "top", "rare", "transaction", "geostats", "sistats",
                "xyseries", "mstats"}


def lookups_read(q):
    return set(re.findall(r"(?:\binputlookup|\blookup)\s+(?:append=\S+\s+)?(?:local=\S+\s+)?([A-Za-z0-9_\-.]+)", q))


def lookups_written(q):
    return set(re.findall(r"\boutputlookup\s+(?:append=\S+\s+)?(?:create_empty=\S+\s+)?(?:override_if_empty=\S+\s+)?"
                          r"(?:key_field=\S+\s+)?([A-Za-z0-9_\-.]+)", q))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True, help="the extracted DA-ESS-ContentUpdate directory")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    d = os.path.join(a.app, "default")
    ss = parse_conf(os.path.join(d, "savedsearches.conf"))
    mc = parse_conf(os.path.join(d, "macros.conf"))
    tr = parse_conf(os.path.join(d, "transforms.conf"))
    app_conf = parse_conf(os.path.join(d, "app.conf"))
    version = app_conf.get("id", {}).get("version", "?")

    def is_ds(m):
        return "customer specific" in mc.get(m, {}).get("description", "")

    def lookup_key(name):  # a lookup definition and the file or collection behind it are the same lookup here
        t = tr.get(name, {})
        return t.get("collection") or t.get("filename") or name

    selected, excluded, support_pool = [], [], []
    for name, s in ss.items():
        if name == "default" or "search" not in s:
            continue
        q = s["search"]
        expanded = expand_macros(q, mc)
        used = sorted(macro_names(q, mc))
        ds_macros = [m for m in used if is_ds(m)]
        ann = s.get("action.correlationsearch.annotations")
        if not ann:
            if name.startswith("ESCU - "):
                support_pool.append((name, s, expanded))
            continue
        ann = json.loads(ann)
        meta = json.loads(s.get("action.correlationsearch.metadata", "{}"))
        dsn = ann.get("data_source", [])
        if not (any(VENDOR.search(m) for m in ds_macros) or any(VENDOR_DS.search(x) for x in dsn)):
            continue
        row = {
            "name": name, "title": name[len("ESCU - "):-len(" - Rule")] if name.endswith(" - Rule") else name,
            "id": meta.get("detection_id"), "version": meta.get("detection_version"),
            "type": ann.get("type"), "deprecated": meta.get("deprecated") == "1",
            "level": s.get("action.notable.param.severity") or "informational",
            "notable": s.get("action.notable") == "1",
            "data_source": dsn, "data_source_macros": ds_macros,
            "datamodels": sorted(set(re.findall(r"datamodel\s*[=:]\s*\"?([A-Za-z_]+)", expanded))),
            "lookups": sorted(lookup_key(x) for x in lookups_read(expanded)),
            "cron_schedule": s.get("cron_schedule"), "earliest": s.get("dispatch.earliest_time"),
            "latest": s.get("dispatch.latest_time"),
        }
        reason = None
        if row["deprecated"]:
            reason = "marked deprecated in the app"
        for kind, val, why in EXCLUDE:
            if reason:
                break
            if (kind == "macro" and val in ds_macros) or (kind == "name" and row["title"] == val) \
                    or (kind == "type" and row["type"] == val) \
                    or (kind == "data_source" and any(x.startswith(val) for x in dsn)):
                reason = why
        if reason:
            excluded.append({"name": name, "type": row["type"], "data_source": dsn,
                             "data_source_macros": ds_macros, "reason": reason})
        else:
            selected.append(row)

    needed = set()
    for r in selected:
        needed |= set(r["lookups"])
    support = []
    for name, s, expanded in support_pool:
        outs = {lookup_key(x) for x in lookups_written(expanded)}
        if outs & needed:
            support.append({"name": name, "title": name[len("ESCU - "):], "writes": sorted(outs & needed),
                            "datamodels": sorted(set(re.findall(r"datamodel\s*[=:]\s*\"?([A-Za-z_]+)", expanded))),
                            "data_source_macros": sorted(m for m in macro_names(s["search"], mc) if is_ds(m)),
                            "cron_schedule": s.get("cron_schedule"), "earliest": s.get("dispatch.earliest_time"),
                            "latest": s.get("dispatch.latest_time")})
    out = {
        "escu_version": version,
        "rule": "see the module docstring of select_escu.py",
        "detections": sorted(selected, key=lambda r: r["name"]),
        "support_searches": sorted(support, key=lambda r: r["name"]),
        "excluded": sorted(excluded, key=lambda r: r["name"]),
        "datamodels": sorted({m for r in selected + support for m in r["datamodels"]}),
    }
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
        f.write("\n")
    by_type = {}
    for r in selected:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
    print(f"ESCU {version}: {len(selected)} detections selected {by_type}, {len(support)} support searches, "
          f"{len(excluded)} excluded; data models {out['datamodels']}", file=sys.stderr)


if __name__ == "__main__":
    main()
