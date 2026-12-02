"""Run the selected ESCU saved searches over the night the way Splunk's scheduler would have run them, and write
alerts.jsonl. Standard library only; run with `python3 -I`.

    SPLUNK_PASSWORD=... python3 -I splunk_detections.py --selected escu_selected.json --index IDX \
        --eventids ../eventids.py --base-url https://127.0.0.1:18089 --out alerts.jsonl

The admin password comes from the SPLUNK_PASSWORD environment variable only.

Scheduling. Every selected saved search is enabled in the installed ESCU app, unchanged: its search, cron_schedule and
dispatch window (for the detections here, hourly at minute 0 over earliest=-70m@m latest=-10m@m). The night is in the
past, so the scheduler cannot run them at the right moments by itself. This script plays the scheduler: for every
cron firing time whose window overlaps the night, it dispatches the saved search through Splunk's own
saved/searches/<name>/dispatch endpoint with dispatch.now set to that firing time, so Splunk computes the window from
the saved search's own settings. Firing times run in order; the searches of one firing time run in parallel, and
support searches (the baselines that fill lookups) run before the detections of the same moment.

Alerts. ESCU detections alert when the search returns results (counttype "number of events", greater than 0), and
Splunk Enterprise Security turns each result row into one notable or risk event. So each result row is one alert.

Events of an alert. A result row is an aggregate; it does not carry the events behind it. Each alert is mapped back to
events with the detection's own base search: the commands before its first transforming command (stats, tstats,
chart, timechart, top, rare, transaction), as split by Splunk's search parser (so pipes inside subsearches, quotes and
macros are handled by Splunk, not by us). The base search runs over the same window; an event belongs to the alert
when its values of the transforming command's BY fields equal the row's values (for multivalue fields: share a
value). BY fields that the row does not carry (renamed or dropped later in the search) are not used. For `tstats`
detections the base search is `| datamodel <model> <root dataset> search` with the tstats `where` clause, and
the data model prefix is removed from the field names, as ESCU's drop_dm_object_name macro does. Alerts with no
mapped event are written with event id `unmapped:<alert>` and counted in the detail file.
"""
import argparse
import base64
import calendar
import datetime
import hashlib
import importlib.util
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

APP = "DA-ESS-ContentUpdate"
TRANSFORMING = {"stats", "tstats", "chart", "timechart", "top", "rare", "transaction", "geostats", "sistats",
                "xyseries", "mstats"}
DM_ROOT = {"Change": "All_Changes", "Authentication": "Authentication", "Risk": "All_Risk",
           "Network_Traffic": "All_Traffic", "Web": "Web", "Endpoint": "Processes"}
FILLNULL = {"unknown", "null", "", "N/A", "0", "-"}

CTX = ssl._create_unverified_context()  # the container's self-signed certificate, on localhost only


class Splunk:
    def __init__(self, base, user, password):
        self.base, self.auth = base, "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def call(self, path, body=None, method=None, timeout=300, ns=None):
        prefix = f"/servicesNS/nobody/{ns}" if ns else "/services"
        url = self.base + prefix + path
        url += ("&" if "?" in url else "?") + "output_mode=json"
        data = urllib.parse.urlencode(body, doseq=True).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method or ("POST" if data is not None else "GET"))
        req.add_header("Authorization", self.auth)
        for attempt in range(6):
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
                    b = r.read().lstrip()
                return json.loads(b) if b[:1] in (b"{", b"[") else {}
            except urllib.error.HTTPError as e:
                msg = e.read()[:400].decode(errors="replace")
                if e.code in (503, 429) and attempt < 5:  # search concurrency limit: wait and retry
                    time.sleep(2 + 2 * attempt)
                    continue
                raise RuntimeError(f"HTTP {e.code} on {path[:80]}: {msg}")
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                if attempt == 5:
                    raise
                time.sleep(2 + 2 * attempt)

    def wait(self, sid, timeout):
        t_end = time.time() + timeout
        delay = 0.2
        while time.time() < t_end:
            st = self.call(f"/search/jobs/{sid}", timeout=60)
            c = st["entry"][0]["content"]
            if c.get("isDone"):
                if c.get("isFailed"):
                    msgs = [m.get("text", "") for m in c.get("messages", []) if m.get("type") in ("FATAL", "ERROR")]
                    raise RuntimeError("search failed: " + "; ".join(msgs)[:300])
                return c
            time.sleep(delay)
            delay = min(delay * 1.5, 2.0)
        self.call(f"/search/jobs/{sid}/control", {"action": "cancel"}, timeout=30)
        raise TimeoutError(f"search {sid} not done after {timeout}s")

    def results(self, sid):
        out, off = [], 0
        while True:
            r = self.call(f"/search/jobs/{sid}/results?count=10000&offset={off}", timeout=300)
            rows = r.get("results", [])
            out.extend(rows)
            if len(rows) < 10000:
                return out
            off += len(rows)

    def messages_of(self, c):
        return [f"{m.get('type')}: {m.get('text', '')}"[:200] for m in c.get("messages", [])
                if m.get("type") in ("WARN", "ERROR", "FATAL")]

    def delete(self, sid):
        try:
            self.call(f"/search/jobs/{sid}", method="DELETE", timeout=30)
        except Exception:
            pass

    def run(self, search, earliest, latest, timeout):
        body = {"search": search, "exec_mode": "normal", "earliest_time": str(earliest),
                "latest_time": str(latest)}
        sid = self.call("/search/jobs", body, timeout=60)["sid"]
        try:
            c = self.wait(sid, timeout)
            return self.results(sid), c
        finally:
            self.delete(sid)


# --- cron and relative time -------------------------------------------------------------------------------------
def _cron_field(spec, lo, hi):
    vals = set()
    for part in spec.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            a, b = (int(x) for x in part.split("-"))
        else:
            a = b = int(part)
            if step != 1:
                b = hi
        vals.update(range(a, b + 1, step))
    return vals


def cron_times(cron, start, end):
    """Epoch seconds (UTC, minute resolution) in [start, end] at which a 5-field cron expression fires."""
    mi, ho, dom, mon, dow = cron.split()
    M, H, D, MO = (_cron_field(mi, 0, 59), _cron_field(ho, 0, 23), _cron_field(dom, 1, 31), _cron_field(mon, 1, 12))
    W = {d % 7 for d in _cron_field(dow, 0, 7)}
    dom_any, dow_any = dom == "*", dow == "*"
    out = []
    t = int(start // 60 * 60)
    while t <= end:
        g = time.gmtime(t)
        if g.tm_min in M and g.tm_hour in H and g.tm_mon in MO:
            dm, dw = g.tm_mday in D, (g.tm_wday + 1) % 7 in W
            if (dm and dw) if (dom_any or dow_any) else (dm or dw):
                out.append(t)
        t += 60
    return out


_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def rel(now, spec):
    """Resolve a Splunk relative time like -70m@m or -90d@d against `now` (UTC)."""
    m = re.fullmatch(r"([+-]\d+)([smhdw])?(?:@([smhdw]))?", spec.strip())
    if not m:
        raise ValueError(f"unsupported relative time {spec!r}")
    t = now + int(m.group(1)) * _UNIT[m.group(2) or "s"]
    if m.group(3):
        t -= t % _UNIT[m.group(3)] if m.group(3) != "w" else (t - 345600) % 604800  # weeks snap to Sunday
    return t


# --- base search and row matching -------------------------------------------------------------------------------
def parse_commands(sp, search):
    r = sp.call("/search/parser?" + urllib.parse.urlencode({"q": "search " + search if not search.lstrip()
                                                             .startswith("|") else search,
                                                             "parse_only": "t"}), timeout=60)
    return [(c["command"], c.get("rawargs", ""), c.get("args")) for c in r.get("commands", [])]


def parse_raw(sp, search):
    return sp.call("/search/parser?" + urllib.parse.urlencode({"q": "search " + search if not search.lstrip()
                                                               .startswith("|") else search,
                                                               "parse_only": "t"}), timeout=60).get("commands", [])


def profile_search(cmds):
    """A search returning, per minute, how many events the detection could see: its leading streaming commands
    (per-event filters and field changes, so the set is a superset of what the full search reads), or for a
    `tstats` detection the same tstats over its data model and where clause, counted by minute. None when the
    detection does not start with an event search."""
    if not cmds:
        return None
    first = cmds[0]
    if first["command"] == "tstats":
        raw = first.get("rawargs", "")
        m = re.search(r"\bby\b(?=[^\"]*$)", raw, re.I)
        head = raw[:m.start()] if m else raw
        return f"| tstats {head} by _time span=1m"
    if first["command"] != "search":
        return None
    parts = []
    for c in cmds:
        if c.get("pipeline") != "streaming" or c["command"] in TRANSFORMING:
            break
        parts.append(f"{c['command']} {c.get('rawargs', '')}")
    return " | ".join(parts) + " | bin _time span=1m | stats count by _time"


def by_fields(rawargs):
    m = re.search(r"\bby\b(.*)$", rawargs, re.I | re.S)
    if not m:
        return []
    out = []
    for tok in re.split(r"[\s,]+", m.group(1).strip()):
        tok = tok.strip().strip('"')
        if tok and "=" not in tok and tok.lower() not in ("as",):
            out.append(tok)
    return out


def base_search(commands):
    """(base search, BY fields, time span) for an ESCU detection, or (None, ...) when it cannot be built."""
    idx = next((i for i, (c, _, _) in enumerate(commands) if c in TRANSFORMING), None)
    if idx is None:
        return " | ".join(f"{c} {a}" for c, a, _ in commands), None, None
    cmd, args, pargs = commands[idx]
    groupby = pargs.get("groupby-fields") if isinstance(pargs, dict) else None
    span = None
    if cmd == "tstats":
        m = re.search(r"\bfrom\s+datamodel\s*=\s*\"?([A-Za-z_]+)(?:\.([A-Za-z_]+))?", args, re.I)
        if not m:
            return None, None, None
        model, ds = m.group(1), m.group(2) or DM_ROOT.get(m.group(1), m.group(1))
        wm = re.search(r"\bwhere\b(.*?)(?:\bby\b|$)", args, re.I | re.S)
        where = re.sub(r"\bnodename\s*=\s*\S+", "", wm.group(1)).strip() if wm else ""
        sm = re.search(r"\bspan\s*=\s*(\d+)([smhd])", args)
        span = int(sm.group(1)) * _UNIT[sm.group(2)] if sm else None
        base = f"| datamodel {model} {ds} search" + (f" | search {where}" if where else "") + f" | rename {ds}.* as *"
        flds = [re.sub(rf"^{re.escape(ds)}\.", "", f) for f in (groupby or by_fields(args))]
        return base, flds, span
    head = " | ".join(f"{c} {a}" for c, a, _ in commands[:idx])
    if head.startswith("search "):
        head = head[len("search "):]
    elif commands and commands[0][0] != "search":
        head = "| " + head
    flds = (groupby or by_fields(args)) if cmd in ("stats", "chart", "timechart", "geostats", "sistats") else None
    return head, flds, span


def vals(v):
    if v is None:
        return set()
    return {str(x) for x in (v if isinstance(v, list) else [v])}


def t_epoch(v):
    try:
        return datetime.datetime.fromisoformat(str(v)).timestamp()
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return None


# --- main loop --------------------------------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selected", required=True)
    ap.add_argument("--index", required=True)
    ap.add_argument("--eventids", required=True)
    ap.add_argument("--out", required=True, help="alerts.jsonl (TTP and Anomaly detections)")
    ap.add_argument("--out-hunting", required=True, help="alerts of Hunting detections, same format")
    ap.add_argument("--detail", required=True)
    ap.add_argument("--base-url", default="https://127.0.0.1:18089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    pw = os.environ.get("SPLUNK_PASSWORD") or sys.exit("splunk_detections.py: SPLUNK_PASSWORD is not set")
    sp = Splunk(a.base_url, a.user, pw)
    spec = importlib.util.spec_from_file_location("eventids", a.eventids)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def event_id(raw):
        try:
            rec = json.loads(raw)
        except ValueError:
            rec = None
        eid = mod.event_id(rec)
        if eid is None and isinstance(rec, dict) and isinstance(rec.get("data"), dict):
            eid = mod.event_id(rec["data"])  # Pub/Sub message of the GCP add-on: the LogEntry is in data
        return eid or "unparsed:" + hashlib.sha256(raw.encode()).hexdigest()[:16]

    sel = json.load(open(a.selected, encoding="utf-8"))
    searches = [dict(d, role="detection") for d in sel["detections"]] + \
               [dict(d, role="support") for d in sel["support_searches"]]

    # Every selected search must exist in the installed app; enable it as a team would (scheduler on). Splunk
    # refuses to enable a search that does not parse (for example one that calls a macro no installed app
    # defines); such a search cannot run for a team either, and is reported as "cannot be enabled".
    missing, not_enabled = [], {}
    for d in searches:
        path = f"/saved/searches/{urllib.parse.quote(d['name'], safe='')}"
        try:
            sp.call(path, ns=APP)
        except RuntimeError as e:
            missing.append((d["name"], str(e)[:120]))
            continue
        try:
            sp.call(path, {"disabled": "0"}, ns=APP)
        except RuntimeError as e:
            not_enabled[d["name"]] = str(e)[:300]
    if missing:
        sys.exit(f"splunk_detections.py: {len(missing)} selected searches are not in the installed app: {missing[:3]}")
    searches = [d for d in searches if d["name"] not in not_enabled]

    r = sp.call("/search/jobs", {"search": f"| tstats min(_time) as a max(_time) as b where index={a.index}",
                                 "exec_mode": "oneshot", "earliest_time": "0"}, timeout=300)
    lo, hi = float(r["results"][0]["a"]), float(r["results"][0]["b"])

    plan = []  # (fire time, 0 support / 1 detection, search)
    times = {}
    for d in searches:
        if d["cron_schedule"] not in times:
            times[d["cron_schedule"]] = cron_times(d["cron_schedule"], lo, hi + 86400)
        # Firing times whose window [now+earliest, now+latest) overlaps the night. Nothing is in the index before
        # the night, so firings before its first event cannot see anything.
        for t in times[d["cron_schedule"]]:
            e, l_ = rel(t, d["earliest"]), rel(t, d["latest"] or "+0s")
            if l_ > lo and e <= hi:
                plan.append((t, 0 if d["role"] == "support" else 1, d))
    # The run ends with the last detection firing that still sees the night; later support runs change nothing.
    last = max(t for t, k, _ in plan if k == 1)
    plan = sorted((p for p in plan if p[0] <= last), key=lambda p: (p[0], p[1]))
    planned_all = len(plan)

    # Skip the firings that cannot alert. A detection's result over a window depends only on the events of that
    # window (and on lookups). If no event the detection reads falls in a window, the search sees exactly what it sees
    # over an empty window. So each detection is (1) dispatched once over an empty window, a week before the night,
    # and (2) profiled: its leading event filter, run once over the night, gives the minutes that hold events it
    # could read. A firing is skipped only when its window holds none of those minutes and the empty-window
    # dispatch returned no rows. Every skip is counted in the detail file.
    prof = {}

    def profile(d):
        out = {"probe_rows": None, "probe_error": None, "minutes": None, "profile_error": None}
        try:
            q = sp.call(f"/saved/searches/{urllib.parse.quote(d['name'], safe='')}", ns=APP)["entry"][0]["content"]["search"]
            ps = profile_search(parse_raw(sp, q))
            if ps:
                rows, _ = sp.run(ps, int(lo) - 7200, int(hi) + 7200, a.timeout)  # starts with "search" or "|"
                out["minutes"] = sorted({int(t_epoch(r["_time"])) for r in rows if r.get("_time")})
        except Exception as e:
            out["profile_error"] = str(e)[:200]
        try:
            ans = sp.call(f"/saved/searches/{urllib.parse.quote(d['name'], safe='')}/dispatch",
                          {"dispatch.now": str(int(lo) - 7 * 86400), "trigger_actions": "0", "force_dispatch": "1"},
                          ns=APP, timeout=120)
            try:
                c = sp.wait(ans["sid"], a.timeout)
                out["probe_rows"] = int(c.get("resultCount", 0))
            finally:
                sp.delete(ans["sid"])
        except Exception as e:
            out["probe_error"] = str(e)[:200]
            out["probe_rows"] = 0  # a failed search raises no alert
        return d["name"], out

    dets = [d for d in searches if d["role"] == "detection"]
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for name, out in ex.map(profile, dets):
            prof[name] = out
    import bisect

    def can_alert(t, d):
        p = prof.get(d["name"])
        if p is None or p["minutes"] is None or p["probe_rows"]:
            return True
        e, l_ = rel(t, d["earliest"]), rel(t, d["latest"])
        i = bisect.bisect_left(p["minutes"], e - 59)
        return i < len(p["minutes"]) and p["minutes"][i] < l_
    skipped = {}
    kept = []
    for t, k, d in plan:
        if k == 0 or can_alert(t, d):
            kept.append((t, k, d))
        else:
            skipped[d["name"]] = skipped.get(d["name"], 0) + 1
    plan = kept
    groups = []
    for t, k, d in plan:
        if not groups or groups[-1][0] != (t, k):
            groups.append(((t, k), []))
        groups[-1][1].append(d)
    print(f"splunk_detections: night {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(lo))} to "
          f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(hi))}; {planned_all} scheduled firings of "
          f"{len(searches)} saved searches, {len(plan)} dispatched in {len(groups)} firing groups "
          f"({planned_all - len(plan)} skipped: no event in the window)", file=sys.stderr, flush=True)

    stats = {d["name"]: {"name": d["name"], "title": d["title"], "role": d["role"], "type": d.get("type"),
                         "level": d.get("level"), "dispatches": 0, "rows": 0, "errors": 0, "error_samples": [],
                         "warnings": set(), "seconds": 0.0, "alerts_unmapped": 0, "mapped_events": 0,
                         "base_search": None, "by_fields": None,
                         "firings_skipped_no_events": skipped.get(d["name"], 0), "profile": {
                             k: (len(v) if k == "minutes" and v is not None else v)
                             for k, v in prof.get(d["name"], {}).items()}}
             for d in searches}
    lock = threading.Lock()
    fired = []  # (search, now, job content, rows)

    def dispatch(d, now):
        t0 = time.time()
        st = stats[d["name"]]
        try:
            ans = sp.call(f"/saved/searches/{urllib.parse.quote(d['name'], safe='')}/dispatch",
                          {"dispatch.now": str(now), "trigger_actions": "0", "force_dispatch": "1"},
                          ns=APP, timeout=120)
            sid = ans["sid"]
            try:
                c = sp.wait(sid, a.timeout)
                rows = sp.results(sid) if int(c.get("resultCount", 0)) else []
                warn = sp.messages_of(c)
            finally:
                sp.delete(sid)
            with lock:
                st["dispatches"] += 1
                st["rows"] += len(rows)
                st["warnings"].update(warn)
                st["seconds"] += time.time() - t0
                st.setdefault("window_check", (c.get("earliestTime"), c.get("latestTime"), now))
                if rows and d["role"] == "detection":
                    fired.append((d, now, c, rows))
        except Exception as e:
            with lock:
                st["dispatches"] += 1
                st["errors"] += 1
                st["seconds"] += time.time() - t0
                if len(st["error_samples"]) < 3:
                    st["error_samples"].append(f"{time.strftime('%Y-%m-%dT%H:%M', time.gmtime(now))}: {e}"[:300])

    t_start = time.time()
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for gi, ((now, _), ds) in enumerate(groups, 1):
            list(ex.map(lambda d: dispatch(d, now), ds))
            if gi % 24 == 0 or gi == len(groups):
                print(f"  {gi}/{len(groups)} firing groups ({time.strftime('%Y-%m-%dT%H:%M', time.gmtime(now))}), "
                      f"{len(fired)} result sets, {time.time() - t_start:.0f}s", file=sys.stderr, flush=True)

    # Map every result row back to events with the detection's base search over the same window.
    parsed = {}
    for d, _, _, _ in fired:
        if d["name"] in parsed:
            continue
        ss = sp.call(f"/saved/searches/{urllib.parse.quote(d['name'], safe='')}", ns=APP)
        q = ss["entry"][0]["content"]["search"]
        try:
            parsed[d["name"]] = base_search(parse_commands(sp, q))
        except Exception as e:
            parsed[d["name"]] = (None, None, None)
            stats[d["name"]]["error_samples"].append(f"parser: {e}"[:300])
        stats[d["name"]]["base_search"], stats[d["name"]]["by_fields"] = parsed[d["name"]][:2]

    alerts = []  # (detection, alert id, [event ids])

    def map_rows(item):
        d, now, c, rows = item
        base, flds, span = parsed[d["name"]]
        evs = []
        if base:
            e, l_ = rel(now, d["earliest"]), rel(now, d["latest"])
            keep = sorted({f for f in (flds if flds is not None else
                                       {k for r in rows for k in r if not k.startswith("_")}) if f != "_time"})
            q = base + " | fields _time _raw " + " ".join(f'"{f}"' for f in keep)
            try:
                evs, _ = sp.run(q if base.startswith("|") else "search " + q, e, l_, a.timeout)
            except Exception as ex:
                with lock:
                    stats[d["name"]]["error_samples"].append(f"base search: {ex}"[:300])
                evs = []
        out = []
        for i, row in enumerate(rows):
            use = [f for f in (flds if flds is not None else [k for k in row if not k.startswith("_")
                                                               and k not in ("firstTime", "lastTime", "count")])
                   if f in row and row[f] not in (None, "", [])]
            ids = []
            for ev in evs:
                ok = True
                for f in use:
                    rv = vals(row[f])
                    if f == "_time":
                        et, rt = t_epoch(ev.get("_time")), t_epoch(row["_time"])
                        if span and et is not None:
                            et -= et % span
                        ok = et is not None and rt is not None and abs(et - rt) < 1
                    elif f in ev:
                        ok = bool(rv & vals(ev[f]))
                    else:
                        ok = bool(rv <= FILLNULL)
                    if not ok:
                        break
                if ok:
                    ids.append(event_id(ev.get("_raw", "")))
            aid = f"{d['title']}@{time.strftime('%Y-%m-%dT%H:%M', time.gmtime(now))}#{i}"
            out.append((d, aid, sorted(set(ids)) or [f"unmapped:{aid}"], row))
        return out

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for res in ex.map(map_rows, fired):
            alerts.extend(res)

    n = {"main": 0, "hunting": 0}
    with open(a.out, "w", encoding="utf-8") as fm, open(a.out_hunting, "w", encoding="utf-8") as fh:
        for d, aid, ids, row in alerts:
            f = fh if d.get("type") == "Hunting" else fm
            n["hunting" if f is fh else "main"] += 1
            st = stats[d["name"]]
            if ids[0].startswith("unmapped:"):
                st["alerts_unmapped"] += 1
            else:
                st["mapped_events"] += len(ids)
            for eid in ids:
                f.write(json.dumps({"alert": aid, "rule": d["title"], "level": d["level"], "event_id": eid}) + "\n")
    rows_out = []
    for st in stats.values():
        st["warnings"] = sorted(st["warnings"])[:5]
        st["seconds"] = round(st["seconds"], 2)
        st["fired"] = st["rows"] > 0
        rows_out.append(st)
    detail = {"cannot_be_enabled": not_enabled, "night": [lo, hi], "scheduled_firings": planned_all, "dispatches": len(plan),
              "skipped_no_events": planned_all - len(plan), "firing_groups": len(groups),
              "alerts_main": n["main"], "alerts_hunting": n["hunting"],
              "alerts_unmapped": sum(s["alerts_unmapped"] for s in rows_out),
              "seconds": round(time.time() - t_start, 1), "searches": rows_out,
              "alert_rows": [{"alert": aid, "rule": d["title"], "type": d.get("type"), "events": len(ids),
                              "row": {k: v for k, v in row.items() if not k.startswith("_")}}
                             for d, aid, ids, row in alerts]}
    with open(a.detail, "w", encoding="utf-8") as f:
        json.dump(detail, f, indent=1, default=str)
    errs = sum(s["errors"] for s in rows_out)
    print(f"splunk_detections: {len(plan)} dispatches, {errs} errors; alerts {n['main']} (TTP and Anomaly) + "
          f"{n['hunting']} (Hunting), {detail['alerts_unmapped']} unmapped", file=sys.stderr)


if __name__ == "__main__":
    main()
