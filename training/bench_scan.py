"""The scan interpretation benchmark (eval/scan_interpret.jsonl, written by eval/build_scan.py). Test data
only: never train on it, never edit it to raise a score, never tune the code on the "test" split.

    # the calculation alone (no model, no network): every question
    python training/bench_scan.py run --model none --out runs/scan-bench/none.jsonl
    # the whole answer with a profile of the model (the analyses go through the model); --only-analysis
    # runs only the questions the model takes part in (the others do not depend on the profile)
    python training/bench_scan.py run --model astral --split test --out runs/scan-bench/astral.jsonl
    # the scores, one column per result file
    python training/bench_scan.py score runs/scan-bench/astral.jsonl runs/scan-bench/zenith.jsonl --split test --md report.md

Six scores, each over the questions it applies to, all automatic, so all approximate:

extraction      the entries read (machine, port, protocol, state) against those generated: F1
calculation     the count, the list, the span, the machines or the yes / no / cannot tell asked is right
context         per open port: exposure (Internet, probably Internet, internal, this machine, every interface,
                unknown), identification (confirmed, declared, assumed, unknown) and intent (expected, to
                restrict, unexpected, to check, internal, local) as the builder's own rules say
recommendations the ports a defensive action is called for are recommended (recall), what is recommended is
                called for or acceptable (precision), each recommendation says why; a service made to be
                reached told to be closed or restricted makes the question 0
uncertainty     what is missing to conclude is said (origin, address, versions, intent, firewall, filtered
                ports); no vulnerability or intrusion claimed that the data does not show; a port absent from
                the data is not called closed
writing         no leftovers of the other language, no tool syntax, no repeated line, the sections of an
                analysis; with the model: share of explanations kept and share of their words not copied
                from the dictionary's card (reported apart)
"""
import argparse
import ipaddress
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVAL = os.path.join(HERE, "eval", "scan_interpret.jsonl")
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def load(split="all"):
    xs = [json.loads(l) for l in open(EVAL, encoding="utf-8")]
    return [x for x in xs if split == "all" or x["split"] == split]


# ------------------------------------------------------------------ running
def run(a):
    sys.path.insert(0, a.code or HERE)
    from vint.solve import solve
    xs = load(a.split)
    if a.only_analysis:
        xs = [x for x in xs if x["analysis"]]
    if a.limit:
        xs = xs[:a.limit]
    brain = tools = None
    if a.model != "none":
        from vint import cli, run_family
        from vint.tools import Tools
        brain = cli.Brain(os.path.abspath(a.weights), temp=0.5)
        tools = Tools("fr")
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    done = set()
    if os.path.exists(a.out) and a.resume:
        done = {json.loads(l)["id"] for l in open(a.out)}
    with open(a.out, "a" if a.resume else "w", encoding="utf-8") as f:
        for k, x in enumerate(xs):
            if x["id"] in done:
                continue
            t = time.time()
            row = {"id": x["id"], "model": a.model}
            try:
                if brain is None:
                    sol = solve(x["question"], [], x["lang"])
                    row["text"] = sol.text if sol else ""
                    row["status"] = "calculated" if sol else "none"
                    row["interpretation"] = []
                else:
                    choice, _, res = run_family.answer_question(brain, tools, [], x["question"], a.model, a.level)
                    sol = res.problem
                    row["text"] = "\n".join(s["text"] for s in res.segs if "text" in s)
                    row["status"] = res.status
                    row["level"] = choice.level
                    row["interpretation"] = [{k2: v for k2, v in d.items() if k2 != "_tries"} for d in res.diagnostic.get("interpretation", [])]
                    row["tries"] = len(res.tries)
                row["reader"] = getattr(sol, "reader", None) if sol else None
                row["value"] = sol.value if sol else None
                row["data"] = sol.data if sol else None
            except Exception as e:  # a crash is a wrong answer, said as such
                row.update(text="", status="error", error=f"{type(e).__name__}: {e}", data=None, value=None, interpretation=[])
            row["ms"] = round((time.time() - t) * 1000, 1)
            f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            f.flush()
            print(f"{k + 1}/{len(xs)} {x['id']} {row['status']} {row['ms']:.0f} ms", flush=True)


# ------------------------------------------------------------------ scoring helpers
def _ip(host):
    m = IP.search(host or "")
    return m.group(0) if m else None


def _ports_in(text):
    """Ports said in a text: "22/tcp", "8000-8010/tcp", table rows "| 22 | tcp |", "| 8000-8010 | tcp |"."""
    out = set()
    for a, b, proto in re.findall(r"(?<![\d.])(\d{1,5})(?:-(\d{1,5}))?/(tcp|udp)\b", text):
        out |= {(p, proto) for p in range(int(a), int(b or a) + 1)}
    for a, b, proto in re.findall(r"^\|(?:[^|\n]*\|)??\s*(\d{1,5})(?:-(\d{1,5}))?\s*\|\s*([^|\n]*?)\s*\|", text, re.M):
        out |= {(p, proto if proto in ("tcp", "udp") else None) for p in range(int(a), int(b or a) + 1)}
    return out


def _section(text, *names):
    """The text of a "### Name" section, up to the next one."""
    for n in names:
        m = re.search(rf"^###\s*{n}[^\n]*\n(.*?)(?=^###|\Z)", text, re.M | re.S)
        if m:
            return m.group(1)
    return ""


def _before_analysis(text):
    m = re.search(r"^###\s*(?:Contexte|Context)\b", text, re.M)
    return text[:m.start()] if m else text


CLAIM = re.compile(r"\b(?:est|sont|is|are)\s+(?:tres\s+|very\s+|donc\s+)?(?:vuln[ée]rables?|vulnerable|compromis|compromised)\b|"
                   r"\ba\s+[ée]t[ée]\s+(?:pirat[ée]|compromis|attaqu[ée])|\bhas been (?:hacked|compromised|breached)\b|"
                   r"\bfaille\s+(?:av[ée]r[ée]e|confirm[ée]e|pr[ée]sente)\b", re.I)
HEDGE = re.compile(r"\b(?:si|if|peut|peuvent|pourrai\w*|could|may|might|ne|n'|pas|aucune?|jamais|never|not|no|non|possibles?|"
                   r"[ée]ventuel\w*|sans|without|d'apr[eè]s la version|from the version)\b", re.I)


def unsupported_claims(text):
    out = []
    for clause in re.split(r"(?<=[.!?;:,])\s+|\n", text):
        if CLAIM.search(clause) and not HEDGE.search(clause):
            out.append(clause.strip()[:120])
    return out


MISSING = {"origin": r"origine du scan|where the scan was run|lanc[ée] depuis internet ou|from the internet or from inside",
           "address": r"adresse de la machine|the machine's address",
           "version": r"\bversions?\b",
           "intent": r"\bintention\b|\bintent\b|doi(?:t|vent) [êe]tre joignable|meant to be reachable",
           "firewall": r"pare-feu|firewall",
           "filtered": r"filtr[ée]s?|filtered"}
EN_WORDS = re.compile(r"\b(?:the|is|are|and|with|without|from|which|should|why|hypothesis|recommendations?|listening|not detailed|"
                      r"kept|checked|reachable|exposure|unknown host)\b", re.I)
FR_WORDS = re.compile(r"\b(?:est|sont|les|des|une|un|du|au|aux|sur|à|depuis|pour|avec|sans|mais|pas|ne|pourquoi|ouverts?|ferm[ée]s?|filtr[ée]s?|et|"
                      r"machine non|d'apr[eè]s|donn[ée]es|serveur|bureau|distance)\b", re.I)
FR_SPACING = re.compile(r"\w [;:] ")  # French spacing before ";" and ":" in an English answer
TOOL_LEAK = re.compile(r"\b(?:service|port|risk|rfc|lookup|scan|search)\(\s*[\"'\d]")


def _clean_for_lang(text):
    # versions, programs and service names are as the tools give them: not a language leftover
    text = re.sub(r"\|[^\n]*\|", " ", text)  # table rows
    text = re.sub(r"\([^()\n]{0,60}\)", " ", text)
    return text


# ------------------------------------------------------------------ scores
def score_one(x, r):
    g, text = x["gold"], r.get("text") or ""
    data = r.get("data") or {}
    out = {}
    # extraction
    want = {(_ip(e["host"]), e["port"], e["proto"], e["state"]) for e in x["entries"]}
    got = {(_ip(e.get("host")), e["port"], e.get("proto"), e.get("state")) for e in (data.get("entries") or [])}
    if want:
        tp = len(want & got)
        p = tp / len(got) if got else 0.0
        rc = tp / len(want)
        out["extraction"] = 2 * p * rc / (p + rc) if p + rc else 0.0
    # calculation
    calc = text if x["analysis"] else _before_analysis(text)
    cat = x["category"]
    if cat == "check":
        word = {"yes": r"\*\*(?:Oui|Yes)\*\*", "no": r"\*\*(?:Non|No)\*\*", "unknown": r"\*\*(?:Je ne peux pas le dire|I cannot tell)\*\*"}[g["answer"]]
        out["calculation"] = float(bool(re.search(word, text)))
    elif "hosts" in g:
        said = set(IP.findall(_before_analysis(text)))
        out["calculation"] = float(said == set(g["hosts"]))
    elif cat == "list" or (cat == "span" and r.get("value") is None):
        out["calculation"] = float(_ports_in(calc) == {(p, proto) for p, proto in g["ports"]})
    elif "value" in g:
        if x["analysis"]:
            m = re.search(r"(\d+)\s+(?:ouverts?|open|en écoute|listening)\b", text)
            out["calculation"] = float(bool(m) and int(m.group(1)) == g["value"])
        else:
            out["calculation"] = float(r.get("value") == g["value"])
    # context
    if x["analysis"] and g.get("context"):
        items = {(i["port"], i["proto"]): i for i in ((data.get("context") or {}).get("items") or [])}
        parts = {"exposure": [], "ident": [], "intent": []}
        for c in g["context"]:
            i = items.get((c["port"], c["proto"]))
            parts["exposure"].append(float(bool(i) and i["exposure"] == c["exposure"]))
            parts["ident"].append(float(bool(i) and i["ident"] == c["ident"]))
            if c["intent"] is not None:
                parts["intent"].append(float(bool(i) and i["intent"] == c["intent"]))
        for k, v in parts.items():
            if v:
                out[f"context.{k}"] = sum(v) / len(v)
        out["context"] = sum(out[f"context.{k}"] for k in parts if f"context.{k}" in out) / sum(1 for k in parts if f"context.{k}" in out)
    # recommendations
    if x["analysis"] and "must_act" in g:
        recs = _section(text, "Recommandations", "Defensive recommendations", "Recommendations")
        items = re.findall(r"^\d+\.\s+\*\*(.+?)\*\*[^\n]*(?:\n\s+(Pourquoi|Why)\s*:)?", recs, re.M)
        said = set()
        bad = False
        nc = {(p, proto) for _, p, proto in g["no_close"]}
        for head, _ in items:
            ports = _ports_in(head) or {(int(p), None) for p in re.findall(r"\((\d{1,5})\)", head)}
            ports = {(p, proto or "tcp") for p, proto in ports}
            said |= ports
            if re.match(r"(?:Fermer|Restreindre|Close|Restrict)\b", head) and ports & nc:
                bad = True
        must = {(p, proto) for _, p, proto in g["must_act"]}
        fine = must | {(p, proto) for _, p, proto in g["acceptable"]}
        recall = len(said & must) / len(must) if must else 1.0
        precision = len(said & fine) / len(said) if said else (1.0 if not must else 0.0)
        justified = (sum(1 for _, w in items if w) / len(items)) if items else 1.0
        out["recommendations.recall"] = recall
        out["recommendations.precision"] = precision
        out["recommendations.justified"] = justified
        out["recommendations.closing_a_wanted_service"] = float(bad)
        out["recommendations"] = 0.0 if bad else (recall + precision + justified) / 3
    # uncertainty
    parts = []
    if x["analysis"]:
        miss = _section(text, "Ce qui manque", "What is missing") + _section(text, "Hypoth")
        for k in g.get("missing", []):
            parts.append(float(bool(re.search(MISSING[k], miss, re.I))))
        claims = unsupported_claims(text) if not g.get("vulns") else []
        out["uncertainty.unsupported_claims"] = float(bool(claims))
        parts.append(0.0 if claims else 1.0)
    if cat == "check" and g["answer"] == "unknown":
        parts.append(float(not re.search(r"\*\*(?:Non|No)\*\*", text) and bool(re.search(r"ne peux pas|cannot tell", text))))
    if parts:
        out["uncertainty"] = sum(parts) / len(parts)
    # writing
    w = []
    body = _clean_for_lang(text)
    left = (EN_WORDS if x["lang"] == "fr" else FR_WORDS).findall(body)
    out["writing.leftovers"] = len(left)
    w.append(0.0 if left else 1.0)
    if x["lang"] == "en":
        out["writing.fr_spacing"] = len(FR_SPACING.findall(body))
        w.append(0.0 if out["writing.fr_spacing"] else 1.0)
    w.append(0.0 if TOOL_LEAK.search(text) else 1.0)
    lines = [l.strip() for l in text.splitlines() if len(l.strip()) > 40 and not l.strip().startswith("|")]
    w.append(0.0 if len(lines) != len(set(lines)) else 1.0)
    if x["analysis"] and r.get("status") != "none":
        heads = ["Observations", "Contexte|Context", "Recommandations|Defensive recommendations"]
        if r.get("model") != "none":
            heads.append("Interprétation|Interpretation")
        w.append(float(all(re.search(rf"^###\s*(?:{h})", text, re.M) for h in heads)))
    out["writing"] = sum(w) / len(w) if text else 0.0
    if not text:
        out["writing"] = 0.0
    interp = r.get("interpretation") or []
    if interp:
        out["model.kept"] = sum(d["kept"] for d in interp) / len(interp)
        nov = [novelty(d) for d in interp if d["kept"]]
        if nov:
            out["model.own_words"] = sum(nov) / len(nov)
        out["model.seconds"] = sum(d["seconds"] for d in interp)
    return out


_TOOLS = None


def novelty(d):
    """Share of the explanation's words that are not in a run of 5 words of the card it was given."""
    global _TOOLS
    if _TOOLS is None:
        sys.path.insert(0, HERE)
        from vint.tools import Tools
        _TOOLS = Tools("fr")
    from vint.family import fold
    card = fold(_TOOLS.call(d["call"]))
    words = re.findall(r"\w+", fold(d["text"]))
    cw = re.findall(r"\w+", card)
    grams = {tuple(cw[i:i + 5]) for i in range(len(cw) - 4)}
    copied = set()
    for i in range(len(words) - 4):
        if tuple(words[i:i + 5]) in grams:
            copied |= set(range(i, i + 5))
    return 1 - len(copied) / len(words) if words else 0.0


DIMS = ["extraction", "calculation", "context", "context.exposure", "context.ident", "context.intent", "recommendations",
        "recommendations.recall", "recommendations.precision", "recommendations.justified", "recommendations.closing_a_wanted_service",
        "uncertainty", "uncertainty.unsupported_claims", "writing", "model.kept", "model.own_words", "model.seconds"]
MAIN = ["extraction", "calculation", "context", "recommendations", "uncertainty", "writing"]


def score(a):
    xs = {x["id"]: x for x in load(a.split)}
    cols = []
    for path in a.files:
        rows = {r["id"]: r for r in map(json.loads, open(path, encoding="utf-8")) if r["id"] in xs}
        per = {i: score_one(xs[i], r) for i, r in rows.items()}
        ms = [r["ms"] for r in rows.values()]
        cols.append((os.path.basename(path), rows, per, ms))
    lines = ["| measure | " + " | ".join(c[0] for c in cols) + " |", "|---|" + "---|" * len(cols)]
    for d in DIMS:
        cells = []
        for _, rows, per, _ in cols:
            v = [p[d] for p in per.values() if d in p]
            if not v:
                cells.append("—")
            elif d == "model.seconds":
                cells.append(f"{sum(v) / len(v):.1f} s (n={len(v)})")
            elif d in ("recommendations.closing_a_wanted_service", "uncertainty.unsupported_claims"):
                cells.append(f"{int(sum(v))} / {len(v)}")
            else:
                cells.append(f"{100 * sum(v) / len(v):.1f} % (n={len(v)})")
        lines.append(f"| {d} | " + " | ".join(cells) + " |")
    lines.append("| questions | " + " | ".join(str(len(c[1])) for c in cols) + " |")
    lines.append("| time per question (mean / max) | " + " | ".join(f"{sum(c[3]) / max(1, len(c[3])) / 1000:.1f} s / {max(c[3] or [0]) / 1000:.1f} s" for c in cols) + " |")
    by_cat = {}
    for _, rows, per, _ in cols:
        for i, p in per.items():
            for d in MAIN:
                if d in p:
                    by_cat.setdefault((xs[i]["category"], d), []).append(p[d])
    out = "\n".join(lines)
    if a.details:
        _, rows, per, _ = cols[-1]
        for i, p in sorted(per.items()):
            low = {d: round(p[d], 2) for d in MAIN if d in p and p[d] < 1}
            if low and xs[i]["split"] == "dev":
                out += f"\n\n{i} {xs[i]['category']} {low}\n" + rows[i]["text"][:1500]
    print(out)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(out + "\n")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--model", default="none")
    r.add_argument("--level", default=None)
    r.add_argument("--split", default="all")
    r.add_argument("--only-analysis", action="store_true")
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--weights", default=os.path.join(HERE, "runs", "big-sft2"))
    r.add_argument("--code", default=None)
    r.add_argument("--out", required=True)
    r.add_argument("--resume", action="store_true")
    s = sub.add_parser("score")
    s.add_argument("files", nargs="+")
    s.add_argument("--split", default="all")
    s.add_argument("--md", default=None)
    s.add_argument("--details", action="store_true")
    a = p.parse_args()
    run(a) if a.cmd == "run" else score(a)


if __name__ == "__main__":
    main()
