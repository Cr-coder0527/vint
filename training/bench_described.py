"""Networks described in sentences (eval/described-*.jsonl): is the diagram Vint draws the one described?

    python training/bench_described.py check eval/described-dev.jsonl                      # the file itself: format, and expected networks that hold
    python training/bench_described.py run --file eval/described-dev.jsonl --out F [--code DIR] [--profile zenith] [--width 6]
    python training/bench_described.py score F [F2 ...] [--details]

--profile none (default) is the exact reader alone, which every profile starts from; astral or zenith add the open
model's reading (--width: several descriptions at once, then the times are not a user's). Test data only: never trained on; the "hidden" file is measured by its counts, never read to tune.

One line of the file: {"id", "lang", "text", "nodes": {id: type or [types accepted]}, "links": [[a, b], ...],
"tunnels": [[a, b], ...]}. A node whose id is written in the text is the device of that name; the others are matched by
their type and their links, whatever they are called. Notes:
    exact        same devices, same links, none more (a match of the two graphs, names and types respected)
    devices      the number of devices of each type is right
    invented     links drawn between two types of devices more often than described; missing: less often
"""
import argparse
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SAME = [{"switch", "l3switch"}, {"internet", "cloud", "box", "modem"}, {"server", "vm", "dns", "dhcp", "nas", "proxy"}, {"computer", "phone"}]


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def kinds(t):
    out = set()
    for x in t if isinstance(t, list) else [t]:
        out |= next((s for s in SAME if x in s), {x})
    return out


def named(text, i):
    return bool(re.search(rf"(?<![\w-]){re.escape(i)}(?![\w-])", text))


def match(item, nodes, links):
    """Whether the drawing is the described network: every node paired with one of its kind (and of its name), links kept."""
    want, have = item["nodes"], nodes
    a = {frozenset(x) for x in item["links"] + item.get("tunnels", [])}
    b = {frozenset(x) for x in links}
    if len(want) != len(have) or len(a) != len(b):
        return False
    da, db = Counter(n for x in a for n in x), Counter(n for x in b for n in x)
    low = {k.lower(): k for k in have}
    cand = {}
    for n, t in want.items():
        if named(item["text"], n) and n.lower() in low:
            cand[n] = [low[n.lower()]]
        else:
            cand[n] = [m for m, u in have.items() if kinds(u) & kinds(t) and da[n] == db[m]]
    order, steps = sorted(want, key=lambda n: (len(cand[n]), -da[n])), [0]

    def go(i, got):
        steps[0] += 1
        if steps[0] > 200000:
            return False
        if i == len(order):
            return True
        n = order[i]
        for m in cand[n]:
            if m in got.values() or any((frozenset((n, o)) in a) != (frozenset((m, p)) in b) for o, p in got.items()):
                continue
            if go(i + 1, {**got, n: m}):
                return True
        return False

    return go(0, {})


def typed(nodes, links):
    key = lambda n: "/".join(sorted(kinds(nodes[n])))
    return Counter(tuple(sorted((key(x), key(y)))) for x, y in links if x in nodes and y in nodes)


def grade(item, rec):
    if not rec.get("nodes"):
        return {"exact": False, "devices": False, "invented": 0, "missing": len(item["links"]) + len(item.get("tunnels", [])), "drawn": False}
    kind = lambda ns: Counter("/".join(sorted(kinds(t))) for t in ns.values())
    a, b = typed(item["nodes"], item["links"] + item.get("tunnels", [])), typed(rec["nodes"], rec["links"])
    return {"exact": match(item, rec["nodes"], rec["links"]), "devices": kind(item["nodes"]) == kind(rec["nodes"]),
            "invented": sum((b - a).values()), "missing": sum((a - b).values()), "drawn": True}


def check(path):
    bad = 0
    sys.path.insert(0, ROOT)
    from vint.topology import TYPES
    for it in load(path):
        links = it["links"] + it.get("tunnels", [])
        why = [f"unknown node {n}" for x in links for n in x if n not in it["nodes"]] + [f"type {t}" for t in it["nodes"].values() for u in (t if isinstance(t, list) else [t]) if u not in TYPES]
        why += ["a link twice"] if len({frozenset(x) for x in links}) != len(links) else []
        why += [] if match(it, {n: (t[0] if isinstance(t, list) else t) for n, t in it["nodes"].items()}, links) else ["does not match itself"]
        bad += bool(why)
        if why:
            print(it["id"], "; ".join(why[:3]))
    print(f"{len(load(path))} descriptions, {bad} to fix")


def run(a):
    code = os.path.abspath(a.code) if a.code else ROOT
    sys.path.insert(0, code)
    os.environ["VINT_TRACES"] = "off"
    from vint.reasoning import exercise
    from vint.tools import Tools
    items, tools, width, here = load(a.file), {x: Tools(x) for x in ("fr", "en")}, 1 if a.profile == "none" else a.width, threading.local()
    if width > 1:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from open_pool import Pool
        from vint import family
        from vint.neural import registry, writer
        engine = registry.of(family.get(a.profile))
        model = Pool(engine, width)
        writer.brain_for = lambda profile, own: here.brain

    def answer(it):
        t0, t, why = time.time(), tools[it["lang"]], []
        if a.profile == "none":
            r = exercise(it["text"], [], t)
        else:
            from vint import run_family
            if width > 1:
                here.brain = writer.OpenBrain(engine, run=model)
            choice, _, res = run_family.answer_question(None, t, [], it["text"], a.profile, a.level)
            r, why = res.problem, choice.why
        top = getattr(r, "topology", None)
        rec = {"id": it["id"], "seconds": round(time.time() - t0, 2), "why": why, "read_by": getattr(r, "read_by", "exact reader"), "text": r.text if r else ""}
        if top is not None:
            rec.update(nodes={n.id: n.type for n in top.nodes.values()}, links=[[x.source, x.target] for x in top.links], labels={n.id: n.label for n in top.nodes.values()})
        return rec

    with open(a.out, "w", encoding="utf-8") as f, ThreadPoolExecutor(width) as pool:
        for rec in pool.map(answer, items):
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
    if width > 1:
        model.close()
    elif a.profile != "none":
        from vint.neural.client import stop_all
        stop_all()


def score(a):
    for path in a.files:
        items = {x["id"]: x for x in load(a.file)}
        recs = [r for r in load(path) if r["id"] in items]
        g = {r["id"]: grade(items[r["id"]], r) for r in recs}
        n = len(g) or 1
        print(f"{path}\n  {len(g)} descriptions: exact {sum(x['exact'] for x in g.values())}, devices right {sum(x['devices'] for x in g.values())}, "
              f"no diagram {sum(not x['drawn'] for x in g.values())}, links invented {sum(x['invented'] for x in g.values())}, missing {sum(x['missing'] for x in g.values())}, "
              f"{sum(r['seconds'] for r in recs) / n:.1f} s each")
        if a.details:
            for k, x in g.items():
                print("   ", k, x)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="do", required=True)
    c = s.add_parser("check")
    c.add_argument("path")
    r = s.add_parser("run")
    for x in ("--file", "--out"):
        r.add_argument(x, required=True)
    r.add_argument("--code")
    r.add_argument("--profile", default="none")
    r.add_argument("--level", default="medium")
    r.add_argument("--width", type=int, default=1)
    k = s.add_parser("score")
    k.add_argument("files", nargs="+")
    k.add_argument("--file", default=os.path.join(ROOT, "eval", "described-dev.jsonl"))
    k.add_argument("--details", action="store_true")
    a = p.parse_args()
    check(a.path) if a.do == "check" else run(a) if a.do == "run" else score(a)
