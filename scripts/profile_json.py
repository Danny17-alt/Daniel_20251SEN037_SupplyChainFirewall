"""
Profile the raw OSV / GitHub Advisory JSON files. Read-only: never changes a file.

Run from the repo root:
    python scripts/profile_json.py data/raw

Prints (1) every JSON key path found and how many records use it, and
(2) checks that decide the keys of the design (duplicates inside one record,
events per range, ranges per package, missing top-level fields).
Use the output to complete the field mapping (every path must be mapped or dropped).
"""
import json
import sys
from collections import Counter
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else "data/raw")
files = sorted(root.rglob("*.json"))

paths = Counter()          # key path -> number of records that contain it
total = 0

def walk(node, prefix, seen):
    """Collect key paths; lists are written as name[]."""
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{prefix}.{k}" if prefix else k
            seen.add(p)
            walk(v, p, seen)
    elif isinstance(node, list):
        for item in node:
            walk(item, prefix + "[]", seen)

top_missing = Counter()
TOP = ["schema_version", "id", "modified", "published", "summary", "details"]

sev_dup_type = 0        # advisories with the same severity type twice
ref_dup_url = 0         # advisories listing the same URL twice
ref_dup_url_type = 0    # advisories listing the same (type, URL) twice
alias_dup = 0
cwe_dup = 0
pkg_dup_in_adv = 0      # same (ecosystem, name) twice in one advisory
ver_dup = 0             # same explicit version twice in one affected entry
event_dup = 0           # same (kind, value) twice in one range
ranges_per_aff = Counter()
events_per_range = Counter()
range_types = Counter()
pairs_gt1 = 0           # ranges that have more than one 'introduced'
affected_total = 0
pkgs = Counter()        # (ecosystem, name) -> advisories using it
max_url = 0

for f in files:
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
    except Exception:
        continue
    total += 1
    seen = set()
    walk(d, "", seen)
    paths.update(seen)
    for t in TOP:
        if not (d.get(t) or "").strip() if isinstance(d.get(t), str) or d.get(t) is None else False:
            top_missing[t] += 1

    types = [s.get("type") for s in d.get("severity") or []]
    if len(types) != len(set(types)):
        sev_dup_type += 1
    refs = d.get("references") or []
    urls = [r.get("url") for r in refs]
    if len(urls) != len(set(urls)):
        ref_dup_url += 1
    tu = [(r.get("type"), r.get("url")) for r in refs]
    if len(tu) != len(set(tu)):
        ref_dup_url_type += 1
    for u in urls:
        max_url = max(max_url, len(u or ""))
    al = d.get("aliases") or []
    if len(al) != len(set(al)):
        alias_dup += 1
    cw = (d.get("database_specific") or {}).get("cwe_ids") or []
    if len(cw) != len(set(cw)):
        cwe_dup += 1

    keys = []
    for a in d.get("affected") or []:
        affected_total += 1
        p = a.get("package") or {}
        k = (p.get("ecosystem"), p.get("name"))
        keys.append(k)
        vs = a.get("versions") or []
        if len(vs) != len(set(vs)):
            ver_dup += 1
        rs = a.get("ranges") or []
        ranges_per_aff[len(rs)] += 1
        for r in rs:
            range_types[r.get("type")] += 1
            ev = r.get("events") or []
            events_per_range[len(ev)] += 1
            es = [tuple(e.items())[0] for e in ev if e]
            if len(es) != len(set(es)):
                event_dup += 1
            if sum(1 for e in ev if "introduced" in e) > 1:
                pairs_gt1 += 1
    if len(keys) != len(set(keys)):
        pkg_dup_in_adv += 1
    for k in set(keys):
        pkgs[k] += 1

print(f"Folder: {root}   records read: {total}")
print("=" * 70)
print("KEY PATHS (path : records that contain it)")
for p, n in sorted(paths.items()):
    print(f"  {p:<60}{n}")
print("=" * 70)
print("Top-level fields missing or empty:", dict(top_missing) or "none")
print("-" * 70)
print("Advisories with the same severity type twice      :", sev_dup_type)
print("Advisories with the same reference URL twice      :", ref_dup_url)
print("Advisories with the same (type, URL) twice        :", ref_dup_url_type)
print("Advisories with a repeated alias                  :", alias_dup)
print("Advisories with a repeated CWE                    :", cwe_dup)
print("Advisories listing the same package twice         :", pkg_dup_in_adv)
print("Affected entries with a repeated explicit version :", ver_dup)
print("Ranges with the same (kind, value) event twice    :", event_dup)
print("Ranges with more than one 'introduced' event      :", pairs_gt1)
print("Longest reference URL (characters)                :", max_url)
print("-" * 70)
print("Affected entries:", affected_total)
print("Ranges per affected entry:", dict(sorted(ranges_per_aff.items())))
print("Events per range:", dict(sorted(events_per_range.items())))
print("Range types:", dict(range_types))
print("Distinct packages:", len(pkgs))
print("Packages used by more than one advisory:", sum(1 for v in pkgs.values() if v > 1))
print("Most repeated packages:", pkgs.most_common(3))
