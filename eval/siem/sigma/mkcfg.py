"""Write a Zircolite config that keeps every field under its full JSON path, as Sigma rules for these sources expect.

Why: by default Zircolite flattens a nested field it has no mapping for to its leaf name and strips every
non-alphanumeric character from that name. `userIdentity.type` becomes `type`, `securityContext.isProxy` becomes
`isProxy`, and a top-level `is_suspicious` becomes `issuspicious`. Rules that test the documented vendor field names
then never match, and nothing reports it. This config adds an identity mapping (`path: path`) for every leaf path in
the events that contains a non-alphanumeric character, so the column name is the path the rule uses.

    python3 -I mkcfg.py [--alias FIELD=ALIAS ...] BASE_CONFIG.yaml TRANSFORMS_DIR OUT.yaml EVENTS.jsonl [EVENTS2.jsonl ...]

BASE_CONFIG is Zircolite's shipped config/config.yaml. Everything in it is kept; the mappings are inserted at the top
of its `mappings:` block (a base mapping with the same key is dropped, so ours wins), and `transforms_dir` is set to
an absolute path so the config works from any directory. Lists are leaves, as in Zircolite.
--alias FIELD=ALIAS (repeatable) adds a Zircolite field alias: the column ALIAS holds the same value as FIELD, so a
rule written against another field name for the same data matches. The sigma engine's fair-alias mode uses it; the
fair mode passes none, so its config keeps the raw log field names only.
Standard library only: the base file is edited as text and the new keys are written as JSON strings (valid YAML).
"""
import json
import re
import sys

NON_ALNUM = re.compile(r"[^A-Za-z0-9]")
TOP_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*:")
MAP_LINE = re.compile(r"""^  (?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s#'"][^:#]*?)):\s""")


def leaf_paths(paths, obj, prefix=""):
    for k, v in obj.items():
        p = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            leaf_paths(paths, v, p)
        else:
            paths.add(p)


def main(argv):
    args, aliases = list(argv[1:]), []
    while args and args[0] == "--alias":
        if len(args) < 2 or "=" not in args[1] or args[1].startswith("=") or args[1].endswith("="):
            sys.exit("mkcfg: --alias needs FIELD=ALIAS")
        aliases.append(tuple(args[1].split("=", 1)))
        args = args[2:]
    if len(args) < 4:
        sys.exit("usage: mkcfg.py [--alias FIELD=ALIAS ...] BASE_CONFIG.yaml TRANSFORMS_DIR OUT.yaml EVENTS.jsonl [...]")
    base, transforms_dir, out_path, event_files = args[0], args[1], args[2], args[3:]
    paths = set()
    for f in event_files:
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                leaf_paths(paths, json.loads(line))
    keep = sorted(p for p in paths if NON_ALNUM.search(p))

    with open(base, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    out, in_map, done_map, dropped, saw_tdir, done_alias = [], False, False, 0, False, False
    alias_lines = [f"  {json.dumps(f)}: {json.dumps(a)}" for f, a in aliases]
    for line in lines:
        if TOP_KEY.match(line):
            in_map = line.startswith("mappings:")
            if aliases and re.match(r"^alias:\s*(\{\s*\})?\s*(#.*)?$", line):
                out.append("alias:")
                out.extend(alias_lines)
                done_alias = True
                continue
            if line.startswith("transforms_dir:"):
                out.append("transforms_dir: " + json.dumps(transforms_dir))
                saw_tdir = True
                continue
            if in_map:
                if line.strip() != "mappings:":
                    sys.exit("mkcfg: expected a block-style 'mappings:' in the base config")
                out.append(line)
                out.extend(f"  {json.dumps(p)}: {json.dumps(p)}" for p in keep)
                done_map = True
                continue
        if in_map:
            m = MAP_LINE.match(line)
            if m:
                key = next(g for g in m.groups() if g is not None)
                if key.strip() in keep:
                    dropped += 1
                    continue
        out.append(line)
    if not done_map:
        sys.exit("mkcfg: no 'mappings:' block in the base config")
    if aliases and not done_alias:
        out.append("alias:")
        out.extend(alias_lines)
    if not saw_tdir:
        out.append("transforms_dir: " + json.dumps(transforms_dir))
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    print(f"mkcfg: {len(paths)} leaf paths, {len(keep)} identity mappings added, {dropped} base mappings replaced, "
          f"{len(aliases)} aliases", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
