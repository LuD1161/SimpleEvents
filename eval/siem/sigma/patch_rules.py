"""Copy a Sigma rule tree and give correlation base rules the `name:` their correlation refers to them by.

Suzaku's correlation rules list their base rules by title (`rules: - IAM CreateUser`), and the base rules carry no
`name:`. Sigma resolves correlation references by rule id or name, so Zircolite (through pySigma) reports
"references 'IAM CreateUser', which no loaded rule defines" and skips the correlation. The base rules, meant as
helpers with `generate: false`, then alert on their own instead. Adding `name: <title>` to each referenced base rule
is the smallest change that loads the correlations as their authors intended. Nothing else in the rules changes.

    python3 -I patch_rules.py SRC_DIR DST_DIR

Prints the number of rules patched. Standard library only (rules are edited as text, one YAML document at a time).
"""
import os
import re
import shutil
import sys

TITLE = re.compile(r"^title:\s*(.+?)\s*$")
NAME = re.compile(r"^name:\s*")


def split_docs(text):
    docs, cur = [], []
    for line in text.split("\n"):
        if line.strip() == "---":
            docs.append(cur)
            cur = []
        else:
            cur.append(line)
    docs.append(cur)
    return docs


def referenced_titles(docs):
    refs = set()
    for doc in docs:
        in_corr = in_rules = False
        for line in doc:
            if re.match(r"^correlation:\s*$", line):
                in_corr = True
                continue
            if in_corr and re.match(r"^\S", line):
                in_corr = False
            if not in_corr:
                continue
            m = re.match(r"^(\s+)rules:\s*$", line)
            if m:
                in_rules = True
                continue
            if in_rules:
                item = re.match(r"^\s+-\s+(.+?)\s*$", line)
                if item:
                    refs.add(item.group(1).strip("'\""))
                elif line.strip():
                    in_rules = False
    return refs


def main(argv):
    if len(argv) != 3:
        sys.exit("usage: patch_rules.py SRC_DIR DST_DIR")
    src, dst = argv[1], argv[2]
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    files = []
    for root, _, names in os.walk(dst):
        files += [os.path.join(root, n) for n in sorted(names) if n.endswith((".yml", ".yaml"))]
    parsed, local = {}, {}
    for f in files:
        with open(f, encoding="utf-8") as fh:
            parsed[f] = split_docs(fh.read())
        local[f] = referenced_titles(parsed[f])
    refs = set().union(*local.values()) if local else set()

    def title_of(doc):
        t = next((TITLE.match(l).group(1) for l in doc if TITLE.match(l)), None)
        return t.strip("'\"") if t else None

    # Suzaku ships each correlation in one file with its base rules, so a reference is resolved in its own file
    # first. Only a reference not found there falls back to a rule elsewhere, and only if exactly one rule has
    # that title (another rule can share the title, and naming both would make the reference ambiguous).
    targets = []
    found = set()
    for f, docs in parsed.items():
        for doc in docs:
            if title_of(doc) in local[f]:
                targets.append(doc)
                found.add(title_of(doc))
    for t in refs - found:
        cands = [d for ds in parsed.values() for d in ds if title_of(d) == t]
        if len(cands) == 1:
            targets.append(cands[0])
    patched = 0
    target_ids = {id(d) for d in targets}
    for f, docs in parsed.items():
        changed = False
        for doc in docs:
            if id(doc) not in target_ids or any(NAME.match(l) for l in doc):
                continue
            last = max((i for i, l in enumerate(doc) if l.strip()), default=-1)
            doc.insert(last + 1, f"name: {title_of(doc)}")
            changed = True
            patched += 1
        if changed:
            with open(f, "w", encoding="utf-8") as fh:
                fh.write("\n---\n".join("\n".join(d) for d in docs))
    print(f"patch_rules: {len(refs)} correlation references, {patched} base rules given a name", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv)
