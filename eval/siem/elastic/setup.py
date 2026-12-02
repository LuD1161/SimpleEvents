"""Set up Kibana the way a security team does before it turns detections on, using only Kibana's own APIs.

    python3 -I setup.py PKG_DIR OUT.json install       install the integrations and the prebuilt rules
    python3 -I setup.py PKG_DIR OUT.json enable        enable the prebuilt rules for the five sources

Reads ES_URL, KIBANA_URL, ES_USER, ES_PASSWORD from the environment (see client.py). Standard library only.

install:
1. Fleet setup (`POST /api/fleet/setup`).
2. Each pinned integration package (aws, okta, gcp, github, google_workspace) is installed by Fleet from the pinned
   archive (`POST /api/fleet/epm/packages`, the upload path Elastic documents for air-gapped installs). Fleet itself
   creates the ingest pipelines, index templates, component templates and the rest of the package's assets. The
   archive's sha256 was checked against pins.env by engine.sh, so these are the same bytes the registry serves.
3. The pinned prebuilt rules package (security_detection_engine) is installed the same way, and Kibana is started
   with `xpack.securitySolution.prebuiltRulesPackageVersion` set to the pin (docker-compose.yml), so the detection
   engine does not replace it with a newer release.
4. All prebuilt rules are installed with the Detection Engine API that the "Install all" button calls
   (`POST /internal/detection_engine/prebuilt_rules/installation/_perform`). Kibana installs them disabled. The
   machine_learning rules are refused by the Basic licence this stack runs on; those errors are recorded.

enable:
5. Every installed prebuilt rule whose index patterns match one of the five sources' data streams, or whose
   related integrations name one of the five packages, is enabled with the bulk action API, except
   `machine_learning` rules: they need anomaly detection jobs trained on weeks of data, and machine learning is off
   in this stack. Nothing in any rule is changed: no query, schedule, lookback, max_signals, severity, exception or
   suppression setting is touched.

OUT.json records the package versions Fleet reports as installed, the prebuilt rule package version, the counts,
and per enabled rule: id, rule_id, name, type, interval, from, max_signals, building block flag, suppression.
"""
import fnmatch
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import client  # noqa: E402

PACKAGES = [("aws", "AWS_PKG"), ("okta", "OKTA_PKG"), ("gcp", "GCP_PKG"), ("github", "GITHUB_PKG"),
            ("google_workspace", "GOOGLE_WORKSPACE_PKG"), ("security_detection_engine", "RULES_PKG")]
SOURCE_PACKAGES = {"aws", "okta", "gcp", "github", "google_workspace"}
# A concrete data stream name per source, in the default namespace: a rule covers a source when one of its index
# patterns matches the name.
STREAMS = ["logs-aws.cloudtrail-default", "logs-okta.system-default", "logs-gcp.audit-default",
           "logs-github.audit-default", "logs-google_workspace.login-default", "logs-google_workspace.admin-default"]


def installed_version(kb, name):
    r = kb.call("GET", f"/api/fleet/epm/packages/{name}", ok404=True)
    item = (r or {}).get("item") or {}
    if item.get("status") == "installed":
        return (item.get("installationInfo") or {}).get("version") or item.get("version")
    return None


def install(pkg_dir, pins, kb, report):
    kb.call("POST", "/api/fleet/setup", {})
    report["packages"] = {}
    for name, key in PACKAGES:
        want = pins[key].rsplit("-", 1)[1]
        have = installed_version(kb, name)
        t0 = time.time()
        if have != want:
            data = open(os.path.join(pkg_dir, pins[key] + ".zip"), "rb").read()
            kb.call("POST", "/api/fleet/epm/packages", data, ctype="application/zip", timeout=1800)
            have = installed_version(kb, name)
        if have != want:
            sys.exit(f"setup: Fleet reports {name} {have}, expected {want}")
        report["packages"][name] = {"version": have, "seconds": round(time.time() - t0, 1)}
        print(f"setup: {name} {have} installed", file=sys.stderr)

    t0 = time.time()
    # What the "Install all" button on the Add Elastic rules page calls in 8.17. It reports per-rule errors; the
    # only expected ones are the machine_learning rules, which a Basic licence refuses.
    r = kb.call("POST", "/internal/detection_engine/prebuilt_rules/installation/_perform", {"mode": "ALL_RULES"},
                timeout=3600)
    errors = [{"message": e.get("message"), "rules": [x.get("name") for x in e.get("rules") or []]}
              for e in r.get("errors") or []]
    unexpected = [e for e in errors if "machine learning" not in (e["message"] or "")]
    if unexpected:
        sys.exit(f"setup: prebuilt rule install errors: {json.dumps(unexpected)[:2000]}")
    status = kb.call("GET", "/api/detection_engine/rules/prepackaged/_status")
    report["prebuilt_install"] = {"summary": r.get("summary"), "errors": errors, "status": status,
                                  "seconds": round(time.time() - t0, 1)}
    # The rules package Kibana actually used for the install.
    report["prebuilt_rules_package"] = installed_version(kb, "security_detection_engine")
    print(f"setup: prebuilt rules: {status.get('rules_installed')} installed, "
          f"{status.get('rules_not_installed')} not installed", file=sys.stderr)


def all_prebuilt(kb):
    out, page = [], 1
    while True:
        r = kb.call("GET", "/api/detection_engine/rules/_find?per_page=500&page=%d"
                    "&filter=alert.attributes.params.immutable:true" % page)
        out += r["data"]
        if page * 500 >= r["total"]:
            return out
        page += 1


def covers(rule):
    pats = rule.get("index") or []
    by_index = any(fnmatch.fnmatch(s, p) for s in STREAMS for p in pats)
    by_integration = any((i or {}).get("package") in SOURCE_PACKAGES for i in rule.get("related_integrations") or [])
    return by_index, by_integration


def package_ml_rules(rules_zip):
    """Names of the machine_learning rules in the pinned package that cover these sources. A Basic licence does
    not install them at all, so they are listed from the package itself."""
    import zipfile
    zf = zipfile.ZipFile(rules_zip)
    latest = {}
    for n in zf.namelist():
        if "/kibana/security_rule/" in n and n.endswith(".json"):
            a = json.loads(zf.read(n))
            a = a.get("attributes") or a
            if a.get("rule_id") and a.get("version", 0) >= latest.get(a["rule_id"], {}).get("version", -1):
                latest[a["rule_id"]] = a
    return sorted(a["name"] for a in latest.values() if a.get("type") == "machine_learning" and any(covers(a)))


def enable(kb, report, rules_zip):
    rules = all_prebuilt(kb)
    chosen, excluded_ml, unrelated = [], [], 0
    for r in rules:
        by_index, by_integration = covers(r)
        if not (by_index or by_integration):
            unrelated += 1
            continue
        if r["type"] == "machine_learning":
            excluded_ml.append(r["name"])
            continue
        chosen.append(r)
    ids = [r["id"] for r in chosen if not r.get("enabled")]
    errors = []
    for i in range(0, len(ids), 50):
        res = kb.call("POST", "/api/detection_engine/rules/_bulk_action",
                      {"action": "enable", "ids": ids[i:i + 50]}, timeout=1800)
        errors += (res.get("attributes") or {}).get("errors") or []
    after = {r["id"]: r for r in all_prebuilt(kb)}
    report["prebuilt_rules_installed"] = len(rules)
    report["rules_for_these_sources"] = len(chosen) + len(set(excluded_ml) | set(package_ml_rules(rules_zip)))
    report["enabled"] = sum(1 for r in chosen if after[r["id"]].get("enabled"))
    report["not_enabled_machine_learning"] = sorted(set(excluded_ml) | set(package_ml_rules(rules_zip)))
    report["enable_errors"] = errors
    report["rules"] = []
    for r in chosen:
        a = after[r["id"]]
        by_index, by_integration = covers(a)
        report["rules"].append({
            "id": a["id"], "rule_id": a["rule_id"], "name": a["name"], "type": a["type"], "version": a["version"],
            "enabled": a.get("enabled"), "interval": a.get("interval"), "from": a.get("from"),
            "max_signals": a.get("max_signals"), "severity": a.get("severity"),
            "building_block": bool(a.get("building_block_type")), "alert_suppression": a.get("alert_suppression"),
            "timestamp_override": a.get("timestamp_override"), "history_window_start": a.get("history_window_start"),
            "matched_by": ("index" if by_index else "") + ("+" if by_index and by_integration else "")
                          + ("integration" if by_integration else ""),
        })
    print(f"setup: {report['enabled']} of {len(chosen)} rules for these sources enabled; "
          f"{len(report['not_enabled_machine_learning'])} machine_learning rules not run; {len(errors)} errors", file=sys.stderr)


def main(argv):
    if len(argv) != 4 or argv[3] not in ("install", "enable"):
        sys.exit(__doc__)
    pkg_dir, out_path, action = argv[1:]
    pins = client.load_pins(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pins.env"))
    kb = client.kibana()
    report = json.load(open(out_path, encoding="utf-8")) if os.path.exists(out_path) else {}
    t0 = time.time()
    if action == "install":
        install(pkg_dir, pins, kb, report)
    else:
        enable(kb, report, os.path.join(pkg_dir, pins["RULES_PKG"] + ".zip"))
    report[f"{action}_seconds"] = round(time.time() - t0, 1)
    json.dump(report, open(out_path, "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main(sys.argv)
