"""Small readers for Splunk .conf files and search macros. Standard library only.

parse_conf reads a .conf file into {stanza: {key: value}}, joining lines continued with a trailing backslash the way
Splunk does. expand_macros expands `macro` and `macro(arg, ...)` references with the definitions of a macros.conf,
recursively, the way splunkd does before it parses a search. It is used only to read which macros, lookups and data
models a detection uses; the searches themselves always run unchanged inside Splunk.
"""
import re

_MACRO = re.compile(r"`([A-Za-z0-9_\-]+)(\((?:[^`]*)\))?`")


def parse_conf(path):
    out, cur = {}, None
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1]
            out.setdefault(cur, {})
            continue
        if cur is None or not s or s.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        while v.endswith("\\") and i < len(lines):
            v = v[:-1] + "\n" + lines[i]
            i += 1
        out[cur][k.strip()] = v
    return out


def split_args(s):
    """Split macro arguments on commas outside quotes and brackets."""
    args, depth, cur, q = [], 0, "", None
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip() or args:
        args.append(cur.strip())
    return args


def _resolve(m, macros):
    name, argstr = m.group(1), m.group(2)
    if argstr:
        args = split_args(argstr[1:-1])
        key = f"{name}({len(args)})"
        st = macros.get(key)
        if st is None:
            return None, key
        body = st.get("definition", "")
        names = [x.strip() for x in st.get("args", "").split(",") if x.strip()]
        for n, v in zip(names, args):
            body = body.replace(f"${n}$", v)
        return body, key
    st = macros.get(name)
    return (st.get("definition", "") if st is not None else None), name


def expand_macros(q, macros, depth=0):
    if depth > 20:
        return q

    def sub(m):
        body, _ = _resolve(m, macros)
        return m.group(0) if body is None else expand_macros(body, macros, depth + 1)
    return _MACRO.sub(sub, q)


def macro_names(q, macros, seen=None, depth=0):
    """Every macro a search uses, directly or through other macros (stanza names, e.g. `name(1)` for one argument)."""
    seen = set() if seen is None else seen
    if depth > 20:
        return seen
    for m in _MACRO.finditer(q):
        body, key = _resolve(m, macros)
        if key in seen:
            continue
        seen.add(key)
        if body:
            macro_names(body, macros, seen, depth + 1)
    return seen
