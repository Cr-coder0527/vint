"""An open model on the benches Vint's own model was measured on: alone, or as Astral and Zenith use it.

    python training/bench_open.py run --arm alone  --engine qwen3.5-9b --bench bench2 --needs model --out F
    python training/bench_open.py run --arm hybrid --engine qwen3.5-9b --profile zenith --level high --out F
    python training/bench2.py score F        # same grades as Vint's own runs (or bench_network.py score, for network300)

alone    the question as it is, no tool, no document, no check: what the model knows
hybrid   the whole of Vint: exact engines, tools, documents, checks, rewriting
--parallel 8 answers eight questions together (training/open_pool.py): same answers rules, wrong times. --sample N takes N
questions of each category, always the same ones. Test data only: never trained on."""
import argparse
import json
import os
import random
import sys
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
ALONE = {"fr": "Tu es un assistant spécialisé en réseaux informatiques, infrastructure et sécurité défensive. Réponds en français, avec exactitude, et dis quand tu ne sais pas ou quand il manque une donnée.",
         "en": "You are an assistant for computer networks, infrastructure and defensive security. Answer accurately, and say when you do not know or when something is missing."}


def items(a):
    rows = [json.loads(x) for x in open(a.bench if a.bench.endswith(".jsonl") else os.path.join(ROOT, "eval", a.bench + ".jsonl"), encoding="utf-8") if x.strip()]
    if a.needs:
        rows = [r for r in rows if r.get("needs") == a.needs]
    if a.category:
        rows = [r for r in rows if r["category"] in a.category.split(",")]
    if a.sample:
        by = {}
        for r in rows:
            by.setdefault(r["category"], []).append(r)
        rows = [r for c in sorted(by) for r in random.Random(f"{a.pick}{c}").sample(by[c], min(a.sample, len(by[c])))]
    return rows


def run(a):
    code = os.path.abspath(a.code or ROOT)
    sys.path.insert(0, code)
    os.environ["VINT_TRACES"] = "off"
    os.environ[f"VINT_ENGINE_{a.profile.upper()}"] = a.engine
    from vint import compose, family, resources, run_family
    from vint.neural import registry, writer
    from vint.neural.client import client
    from vint.tools import Tools
    engine, rows = registry.get(a.engine), items(a)
    sys.path.insert(0, HERE)
    from open_pool import Pool
    model = Pool(engine, a.parallel) if a.parallel > 1 else client(engine)
    resources.record_try = lambda *x: None  # times of a bench are not the user's
    here, one = threading.local(), threading.Lock()
    gather = compose.gather

    def alone_at_a_time(*x, **k):
        with one:
            return gather(*x, **k)

    compose.gather = alone_at_a_time
    writer.brain_for = lambda profile, own: here.brain
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    done = {json.loads(x)["id"] for x in open(a.out, encoding="utf-8") if x.strip()} if os.path.exists(a.out) else set()
    f, t00, n = open(a.out, "a", encoding="utf-8"), time.time(), [0]

    def answer(r):
        t0, seed = time.time(), zlib.crc32(f"{a.seed}:{r['id']}".encode()) % 2 ** 31
        rec = {"id": r["id"], "mode": "model", "arm": a.arm, "engine": a.engine, "seed": a.seed, "missing": [], "reader": None, "data": {}}
        if a.arm == "alone":
            messages, tokens = [{"role": "system", "content": ALONE[r["lang"]]}], 0
            for i, q in enumerate(r["turns"]):
                messages.append({"role": "user", "content": q})
                text, num = model.generate(messages, think=bool(a.think), think_budget=a.think, max_tokens=1600, seed=seed + i,
                                           **engine.sampling["think" if a.think else "direct"])
                text = text.split("</think>", 1)[1].strip() if a.think and "</think>" in text else text.strip()
                messages.append({"role": "assistant", "content": text})
                tokens += num["tokens"]
            rec.update(status="ok", text=text, tokens=tokens, finish=num["finish"])
        else:
            here.brain = writer.OpenBrain(engine, run=model)
            here.brain.seed = seed
            tools, history = Tools(r["lang"]), []
            for q in r["turns"]:
                choice, _, res = run_family.answer_question(None, tools, history, q, a.profile, a.level)
            c = res.tries[res.kept].check if res.tries else None
            rec.update(status=res.status, text="\n".join(s["text"] for s in res.segs if "text" in s), tokens=sum(k.get("tokens") or 0 for t in res.tries for k in t.numbers),
                       missing=list(getattr(res.problem, "missing", None) or []), reader=getattr(res.problem, "reader", None), tries=len(res.tries), kept=res.kept + 1 if res.tries else 0,
                       level=choice.level, error=res.engine_error, hard=[t.report.labels("hard", "fr") for t in res.tries], soft=[t.report.labels("soft", "fr") for t in res.tries],
                       contradicted=c.counts.get("contradicted", 0) if c else None, written=["\n".join(s["text"] for s in t.segs if "text" in s) for t in res.tries],
                       calls=[s["call"] for t in res.tries for s in t.segs if "call" in s], verified_by=res.verified_by, constraints=[m for _, m in getattr(res.report, "constraints", [])], early_stop=res.early_stop)
        rec["seconds"] = round(time.time() - t0, 2)
        with one:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            n[0] += 1
            if n[0] % 10 == 0 or a.parallel == 1:
                print(f"{n[0]}/{len(todo)}  {time.time() - t00:.0f} s", flush=True)

    todo = [r for r in rows if r["id"] not in done]
    with ThreadPoolExecutor(a.parallel) as pool:
        for x in [pool.submit(answer, r) for r in todo]:
            x.result()
    model.close() if a.parallel > 1 else model.stop()
    print(f"{len(todo)} answers in {time.time() - t00:.0f} s -> {a.out}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="do", required=True)
    r = s.add_parser("run")
    r.add_argument("--arm", choices=["alone", "hybrid"], required=True)
    r.add_argument("--engine", default="qwen3.5-9b")
    r.add_argument("--bench", default="bench2")
    r.add_argument("--needs", default="")
    r.add_argument("--category", default="")
    r.add_argument("--sample", type=int, default=0)
    r.add_argument("--pick", default="", help="another word takes other questions")
    r.add_argument("--profile", default="zenith")
    r.add_argument("--level", default="medium")
    r.add_argument("--think", type=int, default=800)
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--parallel", type=int, default=8)
    r.add_argument("--code")
    r.add_argument("--out", required=True)
    run(p.parse_args())
