#!/usr/bin/env python3
"""Compare bleak's tab output with a gitleaks JSON report.

usage: cmp.py BLEAK_OUT GITLEAKS_JSON
Prints counts and the symmetric difference of (file, line, col, rule, secret) keys.
"""
import json
import sys


def bleak_keys(path):
    keys = []
    cur = None
    for line in open(path, encoding="utf-8", errors="replace", newline=""):
        line = line[:-1] if line.endswith("\n") else line
        parts = line.split("\t", 2)
        if len(parts) == 3 and ":" in parts[0] and parts[0].rsplit(":", 2)[-1].isdigit():
            if cur:
                keys.append(cur)
            f, l, c = parts[0].rsplit(":", 2)
            cur = (f, int(l), int(c), parts[1], parts[2])
        elif cur:
            cur = (cur[0], cur[1], cur[2], cur[3], cur[4] + "\n" + line)
    if cur:
        keys.append(cur)
    return keys


def gl_keys(path):
    d = json.load(open(path))
    return [(x["File"], x["StartLine"], x["StartColumn"], x["RuleID"], x["Secret"]) for x in d]


b = sorted(bleak_keys(sys.argv[1]))
g = sorted(gl_keys(sys.argv[2]))
from collections import Counter

cb, cg = Counter(b), Counter(g)
only_b = cb - cg
only_g = cg - cb
print(f"bleak={len(b)} gitleaks={len(g)} only_bleak={sum(only_b.values())} only_gitleaks={sum(only_g.values())}")
for k in sorted(only_b):
    print("  +bleak", k[0], k[1], k[2], k[3], repr(k[4][:60]))
for k in sorted(only_g):
    print("  -gitleaks", k[0], k[1], k[2], k[3], repr(k[4][:60]))
