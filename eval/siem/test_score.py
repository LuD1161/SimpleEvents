"""Tests for score.py and sigma/mkcfg.py, on small synthetic fixtures. Standard library only.

    python3 -I -B -m unittest discover -s eval/siem -p 'test_*.py'

`go test ./eval/siem` runs the same command, so CI runs these with the Go tests.
"""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


score = load("siem_score", os.path.join(HERE, "score.py"))

SCENARIOS = """\
s3_public            attack            aws.cloudtrail                   Bucket made public.  [s3_bucket_public]
fw_open              misconfiguration  gcp.audit                        Firewall open to the world.  [fw_open]
user_off             notable_change    okta.system_log                  A user is deactivated.  [user_deactivated]
offboarded_key       attack            aws.cloudtrail                   An offboarded key is used.  [offboarded]
story_admin          attack            okta.system_log+aws.cloudtrail   Okta admin then AWS admin.  [story]
ci_apply             attribution_case  aws.cloudtrail                   CI applies Terraform.
"""


def lab(eid, scenario="baseline", incident=None, det=(), **kw):
    t = {"event_id": eid, "source": "x", "scenario": scenario, "incident": incident, "detections": list(det)}
    t.update(kw)
    return t


TRUTH = [
    lab("b1"), lab("b2"), lab("b3"),
    lab("n1", noise="credential_stuffing"),                       # neutral by marker field
    lab("n2", scenario="cred_noise", incident="cred_noise-1", **{"class": "noise"}),  # neutral by class
    lab("s1", "s3_public", "s3_public-1", ["s3_bucket_public"], **{"class": "attack"}),
    lab("f1", "fw_open", "fw_open-1", ["fw_open"]),
    lab("u1", "user_off", "user_off-1", ["user_deactivated"]),
    lab("o1", "offboarded_key", "offboarded_key-1", ["offboarded"]),
    lab("o2", "offboarded_key", "offboarded_key-2", ["offboarded"]),
    lab("t1", "story_admin", "story_admin-1", ["story"]),
    lab("c1", "ci_apply", "ci_apply-1"),
]
GENERIC = {"offboarded_key": {"Generic ACL"}}
NEUTRAL = [("class", {"noise"}), ("noise", {"*"})]


class Fixture(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.scen = self.write("scenarios.txt", SCENARIOS)
        self.truth = self.write("truth.jsonl", "".join(json.dumps(t) + "\n" for t in TRUTH))

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def alerts(self, rows):
        return self.write("alerts.jsonl", "".join(json.dumps(r) + "\n" for r in rows))


class ParseScenarios(Fixture):
    def test_class_and_source_are_separate_columns(self):
        m = score.parse_scenarios(self.scen)
        self.assertEqual(m["fw_open"], {"class": "misconfiguration", "source": "gcp.audit", "detections": ["fw_open"]})
        self.assertEqual(m["story_admin"]["source"], "okta.system_log+aws.cloudtrail")
        self.assertEqual(m["ci_apply"], {"class": "attribution_case", "source": "aws.cloudtrail", "detections": []})

    def test_output_without_class_column(self):
        p = self.write("old.txt", "s3_public  aws.cloudtrail  Bucket made public.  [s3_bucket_public]\n")
        self.assertEqual(score.parse_scenarios(p)["s3_public"],
                         {"class": None, "source": "aws.cloudtrail", "detections": ["s3_bucket_public"]})

    def test_unknown_class_fails(self):
        p = self.write("bad.txt", "s3_public  weird  aws.cloudtrail  Bucket.  [s3_bucket_public]\n")
        with self.assertRaises(SystemExit):
            score.parse_scenarios(p)


    TABLE = (
        "\x1b[2mSCENARIO        CLASS             SOURCE                          DETECTION IDS\x1b[0m\n"
        "\x1b[1ms3_public\x1b[0m       attack            aws.cloudtrail                  s3_bucket_public\n"
        "    Bucket made public, with a summary long enough\n"
        "    to wrap onto a second indented line.\n"
        "story_admin     attack            okta.system_log+aws.cloudtrail  okta_admin, iam_escalation\n"
        "    Okta admin then AWS admin.\n"
        "ci_apply        attribution_case  aws.cloudtrail                  -\n"
        "    CI applies Terraform.\n"
        "\n"
        "unclassed       -                 gcp.audit                       fw_open\n"
    )

    def test_table_output(self):
        m = score.parse_scenarios(self.write("table.txt", self.TABLE))
        self.assertEqual(sorted(m), ["ci_apply", "s3_public", "story_admin", "unclassed"])
        self.assertEqual(m["s3_public"], {"class": "attack", "source": "aws.cloudtrail", "detections": ["s3_bucket_public"]})
        self.assertEqual(m["story_admin"]["detections"], ["okta_admin", "iam_escalation"])
        self.assertEqual(m["ci_apply"], {"class": "attribution_case", "source": "aws.cloudtrail", "detections": []})
        self.assertEqual(m["unclassed"], {"class": None, "source": "gcp.audit", "detections": ["fw_open"]})

    def test_table_unknown_class_or_short_row_fails(self):
        head = "SCENARIO  CLASS  SOURCE  DETECTION IDS\n"
        for row in ("s3_public  weird  aws.cloudtrail  -\n", "s3_public  attack  aws.cloudtrail\n"):
            with self.assertRaises(SystemExit):
                score.parse_scenarios(self.write("bad.txt", head + row))


class NoEventLabels(Fixture):
    """A label with event_id null records a change that left no audit record: skipped, and counted."""

    def test_skipped_and_counted(self):
        noev = [lab(None, "no_event", "s3_public-1", **{"class": "attack", "no_event": {"reason": "auth_rejected"}}),
                lab(None, "no_event", "s3_public-1", **{"class": "attack", "no_event": {"reason": "auth_rejected"}})]
        truth = self.write("truth_ne.jsonl", "".join(json.dumps(t) + "\n" for t in noev[:1] + TRUTH + noev[1:]))
        # One event per event label, in label order; the no-event labels have none.
        events = self.write("events.jsonl", "".join(
            json.dumps({"eventTime": f"2026-10-2{i % 7}T00:00:00Z", "userIdentity": {"arn": "arn:x"}}) + "\n"
            for i, _ in enumerate(TRUTH)))
        T = score.Truth(truth, self.scen, events, GENERIC, NEUTRAL)
        self.assertEqual(T.no_event, 2)
        self.assertNotIn(None, T.labels)
        self.assertNotIn("no_event", T.benign)
        self.assertEqual(T.n_events, len(TRUTH))
        self.assertEqual(T.days, 6)
        # Each event line joins to its own label although no-event labels sit before and after them.
        self.assertEqual((T.day["b1"], T.day["s1"], T.day["c1"]), ("2026-10-20", "2026-10-25", "2026-10-24"))
        s = score.score_run(T, score.load_alerts(self.alerts([{"rule": "R", "level": "high", "event_id": "s1"}])))
        self.assertEqual(s["cumulative"][0]["scenarios"], 1)
        self.assertIn("- no-event labels (a change that left no audit record; nothing to alert on, not scored): 2",
                      score.md_report(T, {"r": {"score": s}}, "r", {}))

    def test_other_label_without_event_id_fails(self):
        truth = self.write("truth_poison.jsonl", "".join(json.dumps(t) + "\n" for t in TRUTH + [
            lab(None, "poison", poison="truncated")]))
        with self.assertRaises(SystemExit) as cm:
            score.Truth(truth, self.scen, None)
        self.assertIn("not a no-event label", str(cm.exception))


class LoadAlerts(Fixture):
    def test_two_rules_under_one_alert_id_are_two_alerts_with_their_own_levels(self):
        a = score.load_alerts(self.alerts([
            {"alert": "x", "rule": "R1", "level": "low", "event_id": "b1"},
            {"alert": "x", "rule": "R2", "level": "critical", "event_id": "s1"},
            {"alert": "x", "rule": "R1", "level": "low", "event_id": "b2"},
        ]))
        self.assertEqual(a, [{"rule": "R1", "level": "low", "events": ["b1", "b2"]},
                             {"rule": "R2", "level": "critical", "events": ["s1"]}])

    def test_one_alert_with_two_levels_fails(self):
        p = self.alerts([
            {"alert": "x", "rule": "R1", "level": "low", "event_id": "b1"},
            {"alert": "x", "rule": "R1", "level": "high", "event_id": "b2"},
        ])
        with self.assertRaises(SystemExit) as cm:
            score.load_alerts(p)
        self.assertIn("one alert has one level", str(cm.exception))

    def test_lines_without_alert_id_are_separate_alerts(self):
        a = score.load_alerts(self.alerts([
            {"rule": "R1", "level": "info", "event_id": "b1"},
            {"rule": "R1", "level": "info", "event_id": "b2"},
        ]))
        self.assertEqual(len(a), 2)
        self.assertEqual(a[0]["level"], "informational")

    def test_unknown_level_fails(self):
        with self.assertRaises(SystemExit):
            score.load_alerts(self.alerts([{"rule": "R1", "level": "urgent", "event_id": "b1"}]))


class ScoreRun(Fixture):
    def run_score(self, rows, generic=GENERIC, neutral=NEUTRAL):
        T = score.Truth(self.truth, self.scen, None, generic, neutral)
        return T, score.score_run(T, score.load_alerts(self.alerts(rows)))

    ROWS = [
        {"alert": "a1", "rule": "Bucket public", "level": "critical", "event_id": "s1"},
        {"alert": "a2", "rule": "Firewall open", "level": "high", "event_id": "f1"},
        {"alert": "a3", "rule": "Generic ACL", "level": "high", "event_id": "o1"},
        {"alert": "a4", "rule": "Generic ACL", "level": "high", "event_id": "o2"},
        {"alert": "a5", "rule": "Story rule", "level": "medium", "event_id": "t1"},
        {"alert": "a6", "rule": "Noisy", "level": "high", "event_id": "b1"},
        {"alert": "a7", "rule": "Noisy", "level": "high", "event_id": "n1"},
        {"alert": "a8", "rule": "Noisy", "level": "high", "event_id": "n2"},
        {"alert": "a9", "rule": "Noisy", "level": "high", "event_id": "n1"},
        {"alert": "a9", "rule": "Noisy", "level": "high", "event_id": "b2"},
    ]

    def test_classes_sources_and_generic_marker(self):
        T, s = self.run_score(self.ROWS)
        self.assertEqual(T.cls["fw_open"], "misconfiguration")
        self.assertEqual(T.cls["user_off"], "notable_change")
        self.assertEqual(list(s["by_class"]), ["attack", "misconfiguration", "notable_change"])
        att = s["by_class"]["attack"]
        self.assertEqual((att["caught"], att["caught_specific"], att["total"]), (3, 2, 3))
        self.assertEqual(att["caught_by_generic_rule_only"], ["offboarded_key"])
        self.assertEqual((att["incidents_caught"], att["incidents"]), (4, 4))
        self.assertEqual(s["by_class"]["notable_change"]["missed"], ["user_off"])
        self.assertEqual(s["by_source"]["aws.cloudtrail"]["caught"], 2)
        self.assertEqual(s["by_source"]["gcp.audit"]["caught"], 1)
        self.assertIn("okta.system_log+aws.cloudtrail", s["by_source"])
        any_level = s["cumulative"][0]
        self.assertEqual((any_level["scenarios"], any_level["scenarios_specific"]), (4, 3))
        self.assertEqual(any_level["caught_by_generic_rule_only"], {"offboarded_key": ["Generic ACL"]})

    def test_generic_and_specific_rule_together_is_specific(self):
        rows = self.ROWS + [{"alert": "a10", "rule": "Offboarded key", "level": "low", "event_id": "o2"}]
        _, s = self.run_score(rows)
        self.assertEqual(s["cumulative"][0]["caught_by_generic_rule_only"], {})
        # At medium and above the specific rule (low) drops out and the generic marker returns.
        self.assertEqual(s["cumulative"][2]["caught_by_generic_rule_only"], {"offboarded_key": ["Generic ACL"]})

    def test_neutral_events_are_neither_tp_nor_fp(self):
        T, s = self.run_score(self.ROWS)
        self.assertEqual(T.neutral, {"n1", "n2"})
        self.assertNotIn("cred_noise", T.benign)  # a neutral scenario is not a benign scenario
        self.assertEqual(T.n_baseline, 3)
        self.assertEqual((s["neutral_alerts"], s["neutral_events_alerted"]), (2, 2))
        high = next(r for r in s["per_level"] if r["level"] == "high")
        # a2, a3, a4 are TP; a6 and a9 (its neutral event dropped, b2 left) are FP; a7 and a8 are gone.
        self.assertEqual((high["alerts"], high["tp"], high["baseline_fp"], high["benign_scenario"]), (5, 3, 2, 0))
        self.assertEqual(s["cumulative"][0]["fp_events"], 2)

    def test_without_markers_noise_counts(self):
        T, s = self.run_score(self.ROWS, generic={}, neutral=[])
        self.assertEqual(T.neutral, set())
        self.assertIn("cred_noise", T.benign)
        high = next(r for r in s["per_level"] if r["level"] == "high")
        self.assertEqual((high["alerts"], high["baseline_fp"], high["benign_scenario"]), (7, 3, 1))
        self.assertEqual(s["cumulative"][0]["scenarios_specific"], 4)

    def test_report_prints_class_breakdown_and_footnote(self):
        T, s = self.run_score(self.ROWS)
        md = score.md_report(T, {"r": {"score": s}}, "r", {})
        self.assertIn("## Detection by scenario class, any level", md)
        self.assertIn("| **r** | attack | 3/3 | 2/3 | 4/4 | none |", md)
        self.assertIn("|  | notable_change | 0/1 | 0/1 | 0/1 | `user_off` |", md)
        self.assertIn("Catches by scenario source (any level): aws.cloudtrail 2/2;", md)
        self.assertIn("Caught only by a generic rule", md)
        self.assertIn("`offboarded_key` (Generic ACL)", md)
        self.assertIn("Neutral: 2 alerts on neutral events only", md)

    def test_scoring_file(self):
        p = self.write("scoring.json", json.dumps({"generic_rules": {"x": ["R"]},
                                                   "neutral_labels": [{"field": "class", "values": ["noise"]}]}))
        self.assertEqual(score.load_scoring(p), ({"x": {"R"}}, [("class", {"noise"})]))
        self.assertEqual(score.load_scoring(""), ({}, []))
        bad = self.write("bad.json", json.dumps({"neutral_labels": [{"field": "class"}]}))
        with self.assertRaises(SystemExit):
            score.load_scoring(bad)
        # The shipped file parses and lists the audit's generic rules.
        generic, _ = score.load_scoring(score.DEFAULT_SCORING)
        self.assertIn("AWS S3 PutBucketAcl", generic["offboarded_user_active"])

    def test_cli_writes_json(self):
        d = os.path.join(self.dir.name, "run")
        os.mkdir(d)
        with open(os.path.join(d, "alerts.jsonl"), "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r) + "\n" for r in self.ROWS)
        out = os.path.join(self.dir.name, "siem.json")
        scoring = self.write("scoring.json", json.dumps({"generic_rules": {k: sorted(v) for k, v in GENERIC.items()},
                                                         "neutral_labels": [{"field": "noise", "values": ["*"]},
                                                                            {"field": "class", "values": ["noise"]}]}))
        argv = ["score.py", "--truth", self.truth, "--scenarios", self.scen, "--run", "r=" + d, "--json", out,
                "--scoring", scoring]
        old = sys.argv
        sys.argv = argv
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                score.main()
        finally:
            sys.argv = old
        with open(out, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["data"]["detection_scenarios_by_class"]["notable_change"], ["user_off"])
        self.assertEqual(doc["data"]["neutral_events"], 2)
        self.assertEqual(doc["runs"]["r"]["score"]["by_class"]["misconfiguration"]["caught"], 1)


class MkcfgAlias(unittest.TestCase):
    def run_mkcfg(self, base_text, *extra):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base.yaml")
            ev = os.path.join(d, "events.jsonl")
            out = os.path.join(d, "out.yaml")
            with open(base, "w", encoding="utf-8") as f:
                f.write(base_text)
            with open(ev, "w", encoding="utf-8") as f:
                f.write(json.dumps({"protoPayload": {"methodName": "v1.compute.firewalls.insert"}}) + "\n")
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "sigma", "mkcfg.py"), *extra, base, "/t/", out, ev],
                               capture_output=True, text=True)
            text = ""
            if r.returncode == 0:
                with open(out, encoding="utf-8") as f:
                    text = f.read()
            return r, text

    BASE = "mappings:\n  a.b: b\nalias: {}\ntransforms_dir: x\n"

    def test_no_alias_keeps_base_alias_block(self):
        r, text = self.run_mkcfg(self.BASE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("alias: {}", text)
        self.assertIn('"protoPayload.methodName": "protoPayload.methodName"', text)

    def test_alias_replaces_empty_block(self):
        r, text = self.run_mkcfg(self.BASE, "--alias", "protoPayload.methodName=gcp.audit.method_name")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('alias:\n  "protoPayload.methodName": "gcp.audit.method_name"\n', text)
        self.assertNotIn("alias: {}", text)

    def test_alias_added_when_base_has_none(self):
        r, text = self.run_mkcfg("mappings:\n  a.b: b\n", "--alias", "x.y=z")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('alias:\n  "x.y": "z"', text)

    def test_bad_alias_fails(self):
        r, _ = self.run_mkcfg(self.BASE, "--alias", "nothing")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
