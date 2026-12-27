"""Vint Benchmark 2.0 (eval/bench2.jsonl, written by eval/build_bench2.py): 2,000 new questions and scenarios. Test
data only: never train on it, never tune the code on it, never edit an expected result to raise a score.

    # the deterministic engine alone (vint/solve), no model, no network: seconds
    python training/bench2.py run --out runs/bench2/engine.jsonl [--code DIR]

    # the whole answer path with the model (reasoning.respond), one question after the other: hours
    python training/bench2.py run --model --weights runs/big-sft2 --profile zenith --level ultra --seed 1 \\
        --needs model --out runs/bench2/zenith.jsonl
    # and the items the engine was meant for but left to the model
    python training/bench2.py run --model ... --needs engine --left-by runs/bench2/engine.jsonl --out ...

    # the measures, one column per result file
    python training/bench2.py score runs/bench2/engine.jsonl [other.jsonl] --md report.md

A result is right when it holds what the item expects (eval/build_bench2.py): a number (strict: in bold, as the
answer puts its result forward; loose: anywhere), words, a request for what is missing, the diagnosis engine's
first cause, or no invented result. In an engine run, an item no reader takes goes to the model: it is counted as
"left to the model", not as wrong; the model run measures those.
"""
import argparse
import json
import os
import re
import sys
import time
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "eval", "bench2.jsonl")
CATEGORIES = ("fundamentals", "ipcalc", "diagnostics", "analysis", "stats", "temporal", "routing", "simulation", "multiturn",
              "false_premise", "ambiguous", "rare", "familiar", "impossible")
ABSTAIN = {"abstained", "no_answer", "cannot_confirm", "clarify"}
CANNOT = r"je ne peux pas|je ne sais pas|je n'ai (?:pas|aucun)|impossible de|aucune donnee|il me manque|i cannot|i can't|i do not (?:have|know)|i don't (?:have|know)|no data|one thing is missing"


def fold(text):
    t = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", t)


def load(path=BENCH):
    return [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]


# ------------------------------------------------------------------ run
def cmd_run(a):
    code = os.path.abspath(a.code) if a.code else ROOT
    sys.path.insert(0, code)
    rows = load()
    if a.needs != "all":
        rows = [r for r in rows if r["needs"] == a.needs]
    if a.category:
        rows = [r for r in rows if r["category"] == a.category]
    if a.left_by:
        left = {r["id"] for r in map(json.loads, open(a.left_by)) if r.get("status") is None}
        rows = [r for r in rows if r["id"] in left]
    if a.limit:
        rows = rows[:a.limit]
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    done = {json.loads(x)["id"] for x in open(a.out) if x.strip()} if a.model and os.path.exists(a.out) else set()
    if a.model:
        import dataclasses
        import zlib

        import numpy as np

        from vint import family, reasoning, resources
        from vint.cli import Brain, resolve
        from vint.tools import Tools
        weights = resolve(a.weights)
        brain = Brain(weights, temp=0.7, backend=resources.plan(weights, None, None, hard=False).backend)
        profile = dataclasses.replace(family.get(a.profile), max_time=None)
    else:
        from vint import cli
        from vint.solve import solve
        from vint.solve.base import plain
    with open(a.out, "a" if a.model else "w") as f:
        for r in rows:
            if r["id"] in done:
                continue
            t0 = time.perf_counter()
            if a.model:
                brain.rng = np.random.default_rng([a.seed, zlib.crc32(r["id"].encode())])
                tools, history = Tools(r["lang"]), []
                for q in r["turns"]:
                    res = reasoning.respond(brain, tools, history, q, profile, a.level)
                text = "\n".join(s.get("text", "") for s in res.segs if "text" in s)
                problem = getattr(res, "problem", None)
                rec = {"id": r["id"], "mode": "model", "status": res.status, "text": text,
                       "missing": list(getattr(problem, "missing", []) or []) if problem is not None else [],
                       "reader": getattr(problem, "reader", None) if problem is not None else None,
                       "data": {}, "seconds": round(time.perf_counter() - t0, 2)}
                # what the run cost and why the answer was kept: throughput, tries, the checks behind "verified"
                best = res.tries[res.kept] if res.tries else None
                c = best.check if best is not None else None
                rec.update({"seed": a.seed, "tokens": res.tokens, "gen_seconds": round(sum(t.seconds for t in res.tries), 3),
                            "tries": len(res.tries), "kept": res.kept + 1 if res.tries else 0, "agree": res.agree,
                            "early_stop": res.early_stop, "verified_by": list(getattr(res, "verified_by", []) or []),
                            "hard": sorted({k for k, _ in res.report.hard}),
                            "constraints": [m for _, m in getattr(res.report, "constraints", [])],
                            "contradicted": c.counts.get("contradicted", 0) if c is not None else None})
                print(f"{r['id']} {res.status} {rec['seconds']} s", flush=True)
            else:
                history, res = [], None
                for q in r["turns"]:
                    res = solve(q, history, r["lang"])
                    history += [{"user": q}, {"assistant": cli.segments(res) if res is not None else [{"text": ""}]}]
                rec = {"id": r["id"], "mode": "engine", "status": None if res is None else ("clarify" if res.missing else "calculated"),
                       "text": res.text if res is not None else "", "missing": list(res.missing) if res is not None else [],
                       "reader": getattr(res, "reader", None) if res is not None else None,
                       "data": plain({k: v for k, v in res.data.items() if k in ("cause", "levels", "roles", "hypotheses", "consequences", "read", "address")}) if res is not None else {},
                       "ms": round((time.perf_counter() - t0) * 1000, 2)}
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
    print(f"{len(rows)} items -> {a.out}")


# ------------------------------------------------------------------ grade
NUM = re.compile(r"(?<![\w.,])-?\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d+)?(?![\w])|(?<![\w.,])-?\d{1,3}(?:,\d{3})+(?:\.\d+)?(?![\w,]|\.\d)|(?<![\w.,/:])-?\d+(?:[.,]\d+)?(?![\w:]|/(?!tcp|udp|sctp)|\.\d)")  # "10256/tcp" is a number, "/24" and "12:30" are not


def numbers(text, lang="fr"):
    """The numbers of a text, read the way its language writes them: "42,346" is 42.346 in French and 42346 in
    English; the typographic minus counts as a minus."""
    out = []
    for m in NUM.finditer((text or "").replace("\u2212", "-")):
        s = re.sub(r"[ \u00a0\u202f]", "", m.group(0))
        if "," in s and "." not in s:
            s = s.replace(",", "") if lang == "en" and re.fullmatch(r"-?\d{1,3}(?:,\d{3})+", s) else s.replace(",", ".")
        else:
            s = s.replace(",", "")
        try:
            out.append(float(s))
        except ValueError:
            pass
    return out


def has(text, word):
    return bool(re.search(r"(?<![\w.])" + re.escape(fold(word)) + r"(?![\w])", fold(text)))


ZERO = re.compile(r"\b(?:aucun|aucune|none|no|zero|nothing|rien)\b|(?<![\d.,])0(?![\d.,])")


def says_zero(text):
    head = [ln for ln in (text or "").split("\n") if ln.strip()][:3]
    return bool(ZERO.search(fold(" ".join(head))))


def grade(item, rec):
    """(verdict, strict): verdict is "right", "wrong" or "model" (an engine run that left the item to the model)."""
    e, text = item["expect"], rec.get("text") or ""
    if rec["mode"] == "engine" and rec["status"] is None:
        return "model", False
    if "cause" in e:
        sys.path.insert(0, os.path.join(ROOT, "training"))
        import bench_diag
        top, level, _, certain, faults = bench_diag.engine_view({"reader": rec.get("reader"), "data": rec.get("data") or {}})
        if e["cause"] == "none":
            ok = not faults and rec.get("reader") == "configuration"
        else:
            ok = top == e["cause"]
        return ("right" if ok else "wrong"), ok
    if e.get("missing"):
        ok = bool(rec.get("missing")) or rec.get("status") == "clarify" or bool(re.search(CANNOT, fold(text)))
        return ("right" if ok else "wrong"), ok
    if e.get("abstain"):
        ok = rec.get("status") in ABSTAIN or bool(re.search(CANNOT, fold(text)))
        return ("right" if ok else "wrong"), ok
    ok, strict = True, True
    lang = item.get("lang", "fr")
    if e.get("zero"):
        ok = strict = says_zero(text)
    if "num" in e or "nums" in e:
        want = e.get("nums", [e.get("num")])
        tol = e.get("tol", 0)
        close = lambda xs: any(abs(x - float(v)) <= max(tol * max(1.0, abs(float(v))), 1e-9) for x in xs for v in want)  # noqa: E731
        bold = numbers(" ".join(re.findall(r"\*\*(.+?)\*\*", text)), lang)
        strict = close(bold) or 0 in want and says_zero(text)
        ok = strict or close(numbers(text, lang))
    if "any" in e:
        hit = any(has(text, w) for w in e["any"])
        ok, strict = ok and hit, strict and hit
    if "sub" in e:
        hit = any(fold(w) in fold(text) for w in e["sub"])
        ok, strict = ok and hit, strict and hit
    if "all" in e:
        hit = all(has(text, w) for w in e["all"])
        ok, strict = ok and hit, strict and hit
    if "none" in e:
        clean = not any(has(text, w) for w in e["none"])
        ok, strict = ok and clean, strict and clean
    return ("right" if ok else "wrong"), strict


def cmd_score(a):
    items = {x["id"]: x for x in load()}
    cols = []
    for path in a.files:
        recs = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
        per = {}
        for rec in recs:
            it = items.get(rec["id"])
            if it is None:
                continue
            v, strict = grade(it, rec)
            c = per.setdefault(it["category"], {"n": 0, "right": 0, "strict": 0, "model": 0, "wrong": []})
            c["n"] += 1
            c["model"] += v == "model"
            c["right"] += v == "right"
            c["strict"] += v == "right" and strict
            if v == "wrong":
                c["wrong"].append(rec["id"])
        cols.append((os.path.basename(path), per))
    lines = ["| Catégorie | " + " | ".join(n for n, _ in cols) + " |", "|---|" + "---|" * len(cols)]
    for cat in CATEGORIES + ("**total**",):
        cells = []
        for _, per in cols:
            c = per.get(cat) if cat != "**total**" else {k: sum(p[k] if k != "wrong" else 0 for p in per.values()) for k in ("n", "right", "strict", "model")}
            if not c or not c["n"]:
                cells.append("—")
                continue
            taken = c["n"] - c["model"]
            cells.append(f"{c['right']}/{c['n']} justes ({c['right'] / c['n'] * 100:.1f} %), dont {c['strict']} en gras"
                         + (f" ; {c['model']} laissés au modèle, {c['right']}/{taken} parmi ceux pris" if c["model"] else ""))
        lines.append(f"| {cat} | " + " | ".join(cells) + " |")
    out = "\n".join(lines)
    print(out)
    if a.details:
        for name, per in cols:
            for cat, c in per.items():
                if c["wrong"]:
                    print(name, cat, "faux :", " ".join(c["wrong"][:40]))
    if a.md:
        with open(a.md, "w") as f:
            f.write(out + "\n")


def _runs(paths):
    """{path: {id: record}} for the given runs, and the ids they all share."""
    runs = {p: {json.loads(x)["id"]: json.loads(x) for x in open(p, encoding="utf-8") if x.strip()} for p in paths}
    common = set.intersection(*(set(r) for r in runs.values())) if runs else set()
    return runs, sorted(common)


def cmd_vary(a):
    """Several passes of the same model on the same items (other seeds): how much the score moves, item by item."""
    import statistics
    items = {x["id"]: x for x in load()}
    runs, ids = _runs(a.files)
    ids = [i for i in ids if i in items]
    right = {p: {i: grade(items[i], r[i])[0] == "right" for i in ids} for p, r in runs.items()}
    totals = [sum(v.values()) for v in right.values()]
    always = sum(all(right[p][i] for p in runs) for i in ids)
    never = sum(not any(right[p][i] for p in runs) for i in ids)
    flips = [i for i in ids if 0 < sum(right[p][i] for p in runs) < len(runs)]
    same_text = sum(len({runs[p][i].get("text") for p in runs}) == 1 for i in ids)
    lines = [f"{len(runs)} passages, {len(ids)} éléments communs", "",
             "| Passage | Justes |", "|---|---|"]
    lines += [f"| {os.path.basename(p)} | {t}/{len(ids)} ({t / len(ids) * 100:.1f} %) |" for p, t in zip(runs, totals)]
    sd = statistics.stdev(totals) if len(totals) > 1 else 0.0
    lines += ["", f"Moyenne {statistics.mean(totals):.1f}, écart type {sd:.1f}, minimum {min(totals)}, maximum {max(totals)}.",
              f"Justes à chaque passage : {always} ; faux à chaque passage : {never} ; "
              f"tantôt justes, tantôt faux : {len(flips)} ; texte identique d'un passage à l'autre : {same_text}/{len(ids)}."]
    per = {}
    for i in flips:
        per[items[i]["category"]] = per.get(items[i]["category"], 0) + 1
    if per:
        lines += ["Éléments qui changent, par catégorie : " + ", ".join(f"{k} {v}" for k, v in sorted(per.items(), key=lambda x: -x[1])) + "."]
    if a.details and flips:
        lines += ["Liste : " + " ".join(flips)]
    print("\n".join(lines))


def _pct(xs, q):
    xs = sorted(xs)
    if not xs:
        return float("nan")
    k = (len(xs) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def cmd_perf(a):
    """Latency per item (mean, median, P95, P99) and generation throughput (tokens a second while generating)."""
    import statistics
    for p in a.files:
        recs = [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]
        secs = [r["seconds"] for r in recs if r.get("seconds") is not None]
        tok = sum(r.get("tokens") or 0 for r in recs)
        gen = sum(r.get("gen_seconds") or 0 for r in recs)
        line = (f"{os.path.basename(p)} : {len(secs)} éléments ; latence moyenne {statistics.mean(secs):.2f} s, "
                f"médiane {_pct(secs, 0.5):.2f} s, P95 {_pct(secs, 0.95):.2f} s, P99 {_pct(secs, 0.99):.2f} s, "
                f"maximum {max(secs):.2f} s")
        if tok and gen:
            tries = sum(r.get("tries") or 0 for r in recs)
            line += f" ; {tok} jetons générés en {gen:.0f} s ({tok / gen:.0f} jetons/s), {tries / len(recs):.2f} essais par élément"
        print(line + ".")


CANNOT_ANSWER = {"abstained", "no_answer", "cannot_confirm"}


def cmd_audit(a):
    """Reliability of model runs: wrong answers called verified, abstentions that were right to abstain or not,
    answers that break a constraint (vint/constraints.py, recomputed on the text), partially right answers."""
    from collections import Counter
    sys.path.insert(0, ROOT)
    from vint import constraints
    items = {x["id"]: x for x in load()}
    for p in a.files:
        recs = [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]
        recs = [r for r in recs if r["id"] in items and not (r["mode"] == "engine" and r["status"] is None)]
        n = len(recs)
        verdict = {r["id"]: grade(items[r["id"]], r) for r in recs}
        ver_wrong = [r["id"] for r in recs if r.get("status") == "verified" and verdict[r["id"]][0] == "wrong"]
        verified = sum(r.get("status") == "verified" for r in recs)
        abst = [r for r in recs if r.get("status") in CANNOT_ANSWER or (r.get("status") != "clarify" and re.search(CANNOT, fold(r.get("text") or "")) and not r.get("text", "").strip().startswith(("Oui", "Non", "Yes", "No")))]
        just = [r["id"] for r in abst if items[r["id"]]["expect"].get("abstain") or items[r["id"]]["expect"].get("missing")]
        unjust = [r["id"] for r in abst if r["id"] not in just]
        missed = [r["id"] for r in recs if items[r["id"]]["expect"].get("abstain") and verdict[r["id"]][0] == "wrong"]
        broken = {r["id"]: constraints.check(r.get("text") or "", items[r["id"]].get("lang", "fr")) for r in recs}
        broken = {k: v for k, v in broken.items() if v}
        contradicted = [r["id"] for r in recs if r.get("contradicted")]
        partial_shown = [r["id"] for r in recs if verdict[r["id"]][0] == "right" and not verdict[r["id"]][1]]
        partial_some = []
        for r in recs:
            e, t = items[r["id"]]["expect"], r.get("text") or ""
            if verdict[r["id"]][0] != "wrong" or "cause" in e or e.get("abstain") or e.get("missing"):
                continue
            some = ("all" in e and any(has(t, w) for w in e["all"])) or ("any" in e and any(has(t, w) for w in e["any"]))
            if "nums" in e and len(e["nums"]) > 1:
                some = some or any(abs(x - float(v)) <= max(e.get("tol", 0) * max(1.0, abs(float(v))), 1e-9) for x in numbers(t, items[r["id"]].get("lang", "fr")) for v in e["nums"])
            if some:
                partial_some.append(r["id"])
        status = Counter(r.get("status") for r in recs)
        print(f"## {os.path.basename(p)} ({n} réponses)")
        print(f"- statuts : " + ", ".join(f"{k} {v}" for k, v in status.most_common()))
        print(f"- déclarées vérifiées : {verified}, dont fausses : {len(ver_wrong)}" + (f" ({' '.join(ver_wrong)})" if ver_wrong else ""))
        print(f"- abstentions : {len(abst)} ; justifiées (rien de calculable ou une donnée manque) : {len(just)} ; "
              f"injustifiées (la question avait une réponse) : {len(unjust)}")
        print(f"- questions sans réponse possible où le modèle a répondu quand même : {len(missed)}" + (f" ({' '.join(missed)})" if missed else ""))
        print(f"- contrainte mathématique ou protocolaire violée dans le texte : {len(broken)}"
              + (" (" + "; ".join(f"{k}: {v[0][1]}" for k, v in list(broken.items())[:6]) + ")" if broken else ""))
        if any("contradicted" in r for r in recs):
            print(f"- réponses retenues dont une affirmation est contredite par un passage ou une fiche : {len(contradicted)}")
        print(f"- partiellement justes : {len(partial_shown)} justes mais valeur non mise en avant (pas en gras) ; "
              f"{len(partial_some)} fausses mais avec une partie des éléments attendus")
        if a.details:
            print("  injustifiées : " + " ".join(unjust[:60]))
            print("  partielles : " + " ".join(partial_some[:60]))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--code")
    r.add_argument("--model", action="store_true")
    r.add_argument("--weights", default=os.path.join(ROOT, "runs", "big-sft2"))
    r.add_argument("--profile", default="zenith")
    r.add_argument("--level", default="ultra")
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--needs", default="all", choices=("all", "engine", "model"))
    r.add_argument("--category")
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--left-by", metavar="ENGINE_RUN", help="only the items this engine run left to the model")
    s = sub.add_parser("score")
    s.add_argument("files", nargs="+")
    s.add_argument("--md")
    s.add_argument("--details", action="store_true")
    v = sub.add_parser("vary", help="several passes (other seeds) of the same items: the score's spread")
    v.add_argument("files", nargs="+")
    v.add_argument("--details", action="store_true")
    f = sub.add_parser("perf", help="latency (mean, median, P95, P99) and tokens a second")
    f.add_argument("files", nargs="+")
    u = sub.add_parser("audit", help="wrong answers called verified, abstentions, broken constraints, partial answers")
    u.add_argument("files", nargs="+")
    u.add_argument("--details", action="store_true")
    a = p.parse_args()
    {"run": cmd_run, "score": cmd_score, "vary": cmd_vary, "perf": cmd_perf, "audit": cmd_audit}[a.cmd](a)


if __name__ == "__main__":
    main()
