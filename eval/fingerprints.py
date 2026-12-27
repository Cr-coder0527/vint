"""Fingerprints of the open evaluation sets, for the tools that build training data and must never read eval/.

    python eval/fingerprints.py build OUT        # hashed word 6-grams and whole questions of every open set
    python eval/fingerprints.py check FILE...    # no question of the sets in these training files (as tests/test_eval_isolation.py)

The hashes cannot be turned back into text. Left out: described-hidden.jsonl, which is never opened, and the reserved
scenarios, which are not in this folder."""
import glob
import hashlib
import json
import os
import re
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
N = 6


def fold(t):
    return re.sub(r"[^a-z0-9]+", " ", unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode().lower()).strip()


def h(s):
    return hashlib.blake2b(s.encode(), digest_size=8).hexdigest()


def files():
    out = [p for p in sorted(glob.glob(os.path.join(HERE, "*.jsonl"))) if "hidden" not in os.path.basename(p)]
    return out + [p for p in [os.path.join(HERE, "bench21", "dev.jsonl")] if os.path.exists(p)]


def strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)


def build(out):
    grams, whole = set(), set()
    for p in files():
        for line in open(p, encoding="utf-8"):
            if line.strip():
                for s in strings(json.loads(line)):
                    w = fold(s).split()
                    if len(w) >= 4:
                        whole.add(h(" ".join(w)))
                    grams |= {h(" ".join(w[i:i + N])) for i in range(len(w) - N + 1)}
    with open(out + ".tmp", "w") as f:
        json.dump({"n": N, "files": len(files()), "grams": sorted(grams), "whole": sorted(whole)}, f)
    os.replace(out + ".tmp", out)
    print(f"{len(files())} sets, {len(grams)} {N}-grams, {len(whole)} whole texts -> {out}")


def check(paths):
    qs = set()
    for p in files():
        for line in open(p, encoding="utf-8"):
            if line.strip():
                row = json.loads(line)
                for k in ("question", "q", "opening"):
                    if isinstance(row.get(k), str):
                        qs.add(fold(row[k]))
                qs |= {fold(t) for t in row.get("turns") or [] if isinstance(t, str)}
    qs = {q for q in qs if len(q) >= 25}
    bad = 0
    for p in paths:
        text = fold(open(p, encoding="utf-8", errors="ignore").read())
        n = sum(q in text for q in qs)
        bad += n
        print(f"{p}: {n} evaluation questions found")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    build(sys.argv[2]) if sys.argv[1] == "build" else check(sys.argv[2:])
