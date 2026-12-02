"""Convert the selected SigmaHQ and Suzaku rules with the official pySigma backends and their published pipelines.

    venv/bin/python -I convert.py SIGMA_DIR SUZAKU_DIR OUT_DIR

Runs inside the pinned pySigma venv (see pins.env and fetch.sh). It does what `sigma convert` does, rule set by rule
set, and records the outcome of every rule instead of stopping at the first error:

    sigma convert -t splunk --without-pipeline <rules>          (and -p splunk_cim, -p splunk_windows)
    sigma convert -t lucene --without-pipeline <rules>          (and -p ecs_windows, ecs_kubernetes, ...)
    sigma convert -t esql   --without-pipeline <rules>          (correlation rules only: Lucene has no correlations)

Nothing is edited: no rule is changed, no field mapping is added. A pipeline that is published but does not cover
cloud logs is tried anyway and its outcome recorded, because "which pipeline would a team pick" is part of the result.

Writes, per target and pipeline, OUT_DIR/<target>__<pipeline>.json: one entry per rule with repo, path, id, title,
level, status (converted, failed, no_output) and the queries or the error. Also writes the deployable artifacts a team
would load: OUT_DIR/savedsearches.conf (Splunk) and OUT_DIR/siem_rules.ndjson (Kibana detection rules), both from the
run configuration, and OUT_DIR/selection.json (which files were selected and which were left out, and why).
"""
import collections
import json
import os
import sys
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaRule

# Rule folders per repository. SigmaHQ's gcp folder includes its Google Workspace rules (cloud/gcp/gworkspace).
SIGMAHQ_DIRS = ["rules/cloud/aws", "rules/cloud/gcp", "rules/identity/okta", "rules/application/github"]
SUZAKU_DIRS = ["sigma/aws/cloudtrail", "suzaku/aws/cloudtrail", "sigma/gcp/gworkspace", "suzaku/gws"]
# Suzaku's own do-not-load lists, as shipped in its config/ folder.
SUZAKU_SKIP = ["config/aws_ignore_rule_list.txt", "config/filtered_sigma_rules.txt", "config/gws_ignore_rule_list.txt"]

# (target, pipeline or None, output format). The first entry per target is the configuration that is run.
CONFIGS = [
    ("splunk", None, "default"),
    ("splunk", "splunk_cim", "default"),
    ("splunk", "splunk_windows", "default"),
    ("lucene", None, "default"),
    ("lucene", "ecs_windows", "default"),
    ("lucene", "ecs_kubernetes", "default"),
    ("lucene", "ecs_zeek_beats", "default"),
    ("esql", None, "default"),
]
RUN_CONFIGS = {("splunk", None), ("lucene", None)}


def read_skip(path):
    out = {}
    if not os.path.exists(path):
        return out
    for line in open(path, encoding="utf-8"):
        s = line.split("#", 1)
        uid = s[0].strip()
        if uid:
            out[uid] = s[1].strip() if len(s) > 1 else ""
    return out


def select(sigma_dir, suzaku_dir):
    """The rule files per repo, the files left out and why. A rule id present in both repos is kept once, from
    SigmaHQ: a SIEM keeps one rule per id (Kibana's rule_id) or per name (a savedsearches.conf stanza)."""
    import yaml
    skip = {}
    for f in SUZAKU_SKIP:
        skip.update(read_skip(os.path.join(suzaku_dir, f)))
    sel = {"sigmahq": [], "suzaku": []}
    left_out = []
    seen = {}
    for repo, base, dirs in (("sigmahq", sigma_dir, SIGMAHQ_DIRS), ("suzaku", suzaku_dir, SUZAKU_DIRS)):
        for d in dirs:
            for p in sorted(Path(base, d).rglob("*.yml")):
                try:
                    docs = [x for x in yaml.safe_load_all(p.read_text(encoding="utf-8")) if isinstance(x, dict)]
                except yaml.YAMLError as e:
                    left_out.append({"repo": repo, "path": str(p.relative_to(base)), "reason": f"YAML error: {e}"})
                    continue
                rid = str((docs[0] if docs else {}).get("id", ""))
                if repo == "suzaku" and rid in skip:
                    left_out.append({"repo": repo, "path": str(p.relative_to(base)), "id": rid,
                                     "reason": "Suzaku do-not-load list: " + skip[rid]})
                    continue
                if rid and rid in seen:
                    left_out.append({"repo": repo, "path": str(p.relative_to(base)), "id": rid,
                                     "reason": f"same rule id as {seen[rid]}"})
                    continue
                if rid:
                    seen[rid] = f"{repo}:{p.relative_to(base)}"
                sel[repo].append(p)
    return sel, left_out


def load(paths, base):
    """One collection per repo, so correlation rules can resolve the rules they reference. A correlation rule whose
    references cannot be resolved is recorded as failed and left out, so the rest of the repo still converts."""
    rules, failed = [], []
    for p in paths:
        c = SigmaCollection.from_yaml(p.read_text(encoding="utf-8"), collect_errors=True, resolve_references=False)
        for r in c.rules:
            r._se_path = str(p.relative_to(base))
            errs = getattr(r, "errors", None) or []
            if errs:
                failed.append((r, "rule error: " + "; ".join(str(e) for e in errs)))
                continue
            rules.append(r)
        for e in c.errors:
            failed.append((None, f"{p.relative_to(base)}: {e}"))
    coll = SigmaCollection(rules, resolve_references=False)
    keep = []
    for r in coll.rules:
        if isinstance(r, SigmaCorrelationRule):
            try:
                r.resolve_rule_references(coll)
            except SigmaError as e:
                failed.append((r, f"correlation references: {e}"))
                continue
        keep.append(r)
    return keep, failed


def rule_info(repo, r):
    lv = getattr(r, "level", None)
    return {"repo": repo, "path": getattr(r, "_se_path", None), "id": str(r.id) if r.id else None, "title": r.title,
            "name": r.name, "level": lv.name.lower() if lv else None,
            "kind": "correlation" if isinstance(r, SigmaCorrelationRule) else "rule",
            "generate": bool(getattr(r, "generate", False)) if isinstance(r, SigmaRule) else None}


def convert(plugins, target, pipeline, fmt, repo, paths, base):
    rules, failed = load(paths, base)
    backend_cls = plugins.backends[target]
    pl = plugins.get_pipeline_resolver().resolve([pipeline] if pipeline else [], target)
    results = collections.OrderedDict()
    for r, err in failed:
        if r is None:
            results[f"load-{len(results)}"] = {"repo": repo, "status": "failed", "error": err}
        else:
            results[id(r)] = dict(rule_info(repo, r), status="failed", error=err)
    # Each rule is converted in a collection of its own plus everything it references, so one failing rule cannot
    # stop the others (sigma-cli stops a whole run at the first error unless errors are collected).
    for r in rules:
        info = rule_info(repo, r)
        backend = backend_cls(processing_pipeline=pl, collect_errors=True)
        out = []
        try:
            if isinstance(r, SigmaCorrelationRule):
                coll = SigmaCollection([x.rule for x in r.rules] + [r], resolve_references=True)
                backend.init_processing_pipeline(fmt)
                for x in coll.rules:
                    if isinstance(x, SigmaRule):
                        backend.convert_rule(x, fmt)
                out = backend.convert_correlation_rule(r, fmt)
            else:
                out = backend.convert(SigmaCollection([r], resolve_references=False), fmt)
        except (SigmaError, NotImplementedError, Exception) as e:  # noqa: B014 - record every reason
            results[id(r)] = dict(info, status="failed", error=f"{type(e).__name__}: {e}"[:600])
            continue
        if backend.errors:
            results[id(r)] = dict(info, status="failed",
                                  error="; ".join(f"{type(e).__name__}: {e}" for _, e in backend.errors)[:600])
            continue
        if isinstance(out, str):
            out = [out]
        out = [q for q in (out or []) if q]
        if not out:
            why = "generate: false (a helper rule of a correlation)" if info.get("generate") is False and \
                isinstance(r, SigmaRule) and r._backreferences else "no query produced"
            results[id(r)] = dict(info, status="no_output", error=why)
            continue
        results[id(r)] = dict(info, status="converted", queries=[q if isinstance(q, str) else json.dumps(q) for q in out])
    return list(results.values())


def main(argv):
    if len(argv) != 4:
        sys.exit(__doc__)
    sigma_dir, suzaku_dir, out_dir = argv[1:]
    os.makedirs(out_dir, exist_ok=True)
    plugins = InstalledSigmaPlugins.autodiscover()
    sel, left_out = select(sigma_dir, suzaku_dir)
    json.dump({"selected": {k: [str(p) for p in v] for k, v in sel.items()}, "left_out": left_out,
               "sigmahq_dirs": SIGMAHQ_DIRS, "suzaku_dirs": SUZAKU_DIRS, "suzaku_skip_lists": SUZAKU_SKIP},
              open(os.path.join(out_dir, "selection.json"), "w"), indent=1)
    bases = {"sigmahq": sigma_dir, "suzaku": suzaku_dir}
    summary = {}
    for target, pipeline, fmt in CONFIGS:
        rows = []
        for repo in ("sigmahq", "suzaku"):
            rows += convert(plugins, target, pipeline, fmt, repo, sel[repo], bases[repo])
        name = f"{target}__{pipeline or 'none'}"
        json.dump(rows, open(os.path.join(out_dir, name + ".json"), "w"), indent=1)
        c = collections.Counter((r["repo"], r["status"]) for r in rows)
        summary[name] = {f"{repo}:{st}": n for (repo, st), n in sorted(c.items())}
        print(f"convert: {name}: " + ", ".join(f"{k} {v}" for k, v in summary[name].items()), file=sys.stderr)

    # The artifacts a team would deploy, from the run configurations, exactly as sigma-cli writes them.
    for target, fmt, fname in (("splunk", "savedsearches", "savedsearches.conf"),
                               ("lucene", "siem_rule_ndjson", "siem_rules.ndjson")):
        # One collection of all plain rules that converted, as one sigma-cli call over both repos would write it.
        rules = []
        for repo in ("sigmahq", "suzaku"):
            loaded, _ = load(sel[repo], bases[repo])
            rules += [r for r in loaded if isinstance(r, SigmaRule)]
        b = plugins.backends[target](processing_pipeline=plugins.get_pipeline_resolver().resolve([], target),
                                     collect_errors=True)
        res = b.convert(SigmaCollection(rules, resolve_references=False), fmt)
        if isinstance(res, str):
            text = res
        else:
            text = "\n".join(x if isinstance(x, str) else json.dumps(x) for x in res)
        open(os.path.join(out_dir, fname), "w", encoding="utf-8").write(text + "\n")
    json.dump(summary, open(os.path.join(out_dir, "summary.json"), "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv)
