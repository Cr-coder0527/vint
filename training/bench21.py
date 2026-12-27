"""The Vint 2.1 bench, development part (eval/bench21/dev.jsonl): run a system on it, then grade the answers.

    # the deterministic engines alone (vint/solve), no model, no network: a few seconds
    python training/bench21.py run --arm engine --out runs/bench21/engine.jsonl [--code DIR]
    # the whole system as the web page answers (engines first, then the model), or the model with the engines off
    python training/bench21.py run --arm hybrid --profile zenith --level ultra --seed 1 --out ... [--sample 300]
    python training/bench21.py run --arm model  --profile zenith --level ultra --seed 1 --out ... [--sample 300]
    # the grades, one column per result file
    python training/bench21.py score runs/bench21/*.jsonl [--md report.md]

Grading reads the visible text only (eval/bench21/grade.py), the same way for every arm. In an engine run, an item no
engine takes counts as failed and is listed apart ("left to the model"). --sample picks the same items for every
arm and seed (a fixed draw over the ids). The reserved part is never read here.
"""
import argparse
import json
import os
import random
import sys
import time
import zlib
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "eval", "bench21")
sys.path.insert(0, BENCH)
import grade as G  # noqa: E402
import schema  # noqa: E402

DEV = os.path.join(BENCH, "dev.jsonl")


def load(path=DEV, sample=None, families=None):
    items = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    if families:
        items = [x for x in items if x["family"] in families]
    if sample:
        rng = random.Random(2101)
        items = sorted(rng.sample(items, min(sample, len(items))), key=lambda x: x["id"])
    return items


def run(a):
    if a.code:
        sys.path.insert(0, os.path.abspath(a.code))
    from vint import cli, reasoning, run_family
    from vint.tools import Tools
    from vint.verify import answer_text
    items = load(sample=a.sample, families=a.family)
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(x)["id"] for x in open(a.out) if x.strip()}
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    brain = None
    if a.arm != "engine":
        import numpy as np
        from vint import resources
        weights = cli.resolve(a.weights)
        brain = cli.Brain(weights, temp=0.0, backend=resources.plan(weights, "auto").backend)
        if a.arm == "model":
            reasoning.exercise = lambda *x, **k: None  # no engine intercepts: the model answers every message
            run_family.reasoning.exercise = reasoning.exercise
    with open(a.out, "a", encoding="utf-8") as out:
        for x in items:
            if x["id"] in done:
                continue
            tools = Tools(x["lang"], fmt=1)
            history, t0, status, text, taken = [], time.time(), None, "", None
            if brain is not None:
                brain.rng = np.random.default_rng([a.seed, zlib.crc32(x["id"].encode())])
            for q in x["turns"]:
                if a.arm == "engine":
                    r = reasoning.exercise(q, history, tools)
                    segs = cli.segments(r) if r is not None else [{"text": ""}]
                    history += [{"user": q}, {"assistant": segs}]
                    status = None if r is None else ("clarify" if r.missing else "calculated")
                    taken = None if r is None else (getattr(r, "reader", "") or r.kind)
                    text = r.text if r is not None else ""
                else:
                    _, _, res = run_family.answer_question(brain, tools, history, q, a.profile, a.level, online=False)
                    status, text = res.status, answer_text(res.segs)
                    taken = getattr(getattr(res, "problem", None), "reader", None)
            rec = {"id": x["id"], "arm": a.arm, "seed": a.seed if brain is not None else None, "status": status,
                   "engine": taken, "answer": text, "seconds": round(time.time() - t0, 2)}
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            if brain is not None:
                print(x["id"], status, rec["seconds"], flush=True)


def score(a):
    items = {x["id"]: x for x in load()}
    cols = []
    for path in a.files:
        recs = [json.loads(x) for x in open(path) if x.strip()]
        rows = []
        for r in recs:
            x = items.get(r["id"])
            if x is None:
                continue
            g = G.grade(x, r.get("answer") or "")
            rows.append((x, r, g))
        cols.append((os.path.basename(path), rows))

    def cell(rows, key=None):
        sel = [(x, r, g) for x, r, g in rows if key is None or key(x)]
        if not sel:
            return "—"
        ok = sum(g["pass"] for _, _, g in sel)
        share = sum(g["share"] for _, _, g in sel) / len(sel)
        left = sum(1 for _, r, _ in sel if r.get("arm") == "engine" and r.get("status") is None)
        s = f"{ok}/{len(sel)} ({100 * ok / len(sel):.1f} %), parties {100 * share:.0f} %"
        return s + (f", {left} laissés au modèle" if left else "")
    lines = ["| | " + " | ".join(n for n, _ in cols) + " |", "|---|" + "---|" * len(cols)]
    groups = [("**total**", None)]
    axes = sorted({x["axis"] for _, rows in cols for x, _, _ in rows})
    fams = sorted({x["family"] for _, rows in cols for x, _, _ in rows})
    groups += [(f"axe {ax}", (lambda ax: lambda x: x["axis"] == ax)(ax)) for ax in axes]
    groups += [(f["family"] if isinstance(f, dict) else f, (lambda f: lambda x: x["family"] == f)(f)) for f in fams]
    groups += [(f"langue {l}", (lambda l: lambda x: x["lang"] == l)(l)) for l in ("fr", "en")]
    for name, key in groups:
        lines.append(f"| {name} | " + " | ".join(cell(rows, key) for _, rows in cols) + " |")
    text = "\n".join(lines)
    if a.fails:
        for n, rows in cols:
            reasons = defaultdict(int)
            for x, r, g in rows:
                for f in g["failed"]:
                    reasons[(x["family"], f.split(" [")[0].split(" {")[0])] += 1
            text += f"\n\n{n}, failures by family and reason:\n" + "\n".join(f"- {k[0]} {k[1]}: {v}" for k, v in sorted(reasons.items(), key=lambda kv: -kv[1])[:40])
    print(text)
    if a.md:
        open(a.md, "w").write(text + "\n")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--arm", choices=("engine", "hybrid", "model"), required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--code")
    r.add_argument("--weights", default=os.path.join(ROOT, "runs", "big-sft2"))
    r.add_argument("--profile", default="zenith")
    r.add_argument("--level", default="ultra")
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--sample", type=int)
    r.add_argument("--family", action="append")
    s = sub.add_parser("score")
    s.add_argument("files", nargs="+")
    s.add_argument("--md")
    s.add_argument("--fails", action="store_true")
    a = p.parse_args()
    run(a) if a.cmd == "run" else score(a)


if __name__ == "__main__":
    main()
