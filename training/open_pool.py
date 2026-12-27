"""An open model answering several requests at once, for the benches only: same messages and same rules as
vint/neural/worker.py (limit on the reasoning, stop strings, sampling, one seed per request), several sequences a step.
Measured on this machine: 109 tokens a second for six answers together, 21 for one alone. Its times say nothing of what
a user waits: bench_open.py measures those on single answers (--parallel 1).

Run by Pool below in the mlx-lm environment; it reads and writes JSON lines."""
import copy
import json
import os
import queue
import subprocess
import sys
import threading
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def serve(path, width):
    import importlib.util
    spec = importlib.util.spec_from_file_location("vint_worker", os.path.join(ROOT, "vint", "neural", "worker.py"))
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    out = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)
    import mlx.core as mx
    from mlx_lm.generate import BatchGenerator
    from mlx_lm.models.cache import make_prompt_cache
    m = worker.Model(path)
    mx.set_cache_limit(1024 * 1024 * 1024)
    gen = BatchGenerator(m.model, stop_tokens=[[t] for t in m.tok.eos_token_ids], completion_batch_size=width, prefill_batch_size=2)
    new, live = queue.Queue(), {}

    def listen():
        for line in sys.stdin:
            new.put(json.loads(line))
        os._exit(0)

    def sampler(req):
        temp, top_p, top_k = float(req.get("temp") or 0), float(req.get("top_p") or 0), int(req.get("top_k") or 0)
        if not temp:
            return lambda lp: mx.argmax(lp, axis=-1)
        state = {"key": mx.random.key(int(req.get("seed") or 0))}

        def draw(lp):
            state["key"], k = mx.random.split(state["key"])
            # mlx-lm's top_p then top_k, without sorting the whole vocabulary for each sequence: the top_k first tokens,
            # and among them those the more likely ones do not already make top_p
            n = top_k or 1000
            idx = mx.argpartition(-lp, n, axis=-1)[..., :n]
            top = mx.take_along_axis(lp, idx, axis=-1)
            order = mx.argsort(-top, axis=-1)
            idx, top = mx.take_along_axis(idx, order, axis=-1), mx.take_along_axis(top, order, axis=-1)
            if 0 < top_p < 1:
                p = mx.exp(top)
                top = mx.where(mx.cumsum(p, axis=-1) - p < top_p, top, -mx.inf)
            drawn = mx.random.categorical(top * (1 / temp), key=k)
            return mx.take_along_axis(idx, drawn[..., None], axis=-1).squeeze(-1)
        return draw

    def begin(req):
        text = m.render(req)
        cut = text.find("<|im_start|>user")
        head, tail = (m.encode(text[:cut]), m.encode(text[cut:])) if cut > 0 else ([], m.encode(text))
        cache = make_prompt_cache(m.model)
        if head:
            kept = next((p for p in m.prefixes if p[0] == head), None)
            if kept is None:
                m._feed(head, cache, lambda: None)
                kept = (head, cache)
                m.prefixes = [kept] + m.prefixes[:3]
            cache = copy.deepcopy(kept[1])
        s = {"req": req, "tokens": head + tail, "fresh": [], "text": "", "all": "", "think": bool(req.get("think")), "thought": 0, "said": 0, "logp": 0.0,
             "sampler": sampler(req), "t0": time.time(), "detok": m.tok.detokenizer, "cut": False}
        put(s, tail, cache)

    def put(s, todo, cache):
        room = (int(s["req"].get("think_budget") or 0) if s["think"] else 0) + int(s["req"].get("max_tokens", 800)) + 8
        uid = gen.insert([todo], [room], caches=[cache], samplers=[s["sampler"]])[0]
        live[uid] = s

    def end(uid, why):
        s = live.pop(uid)
        n = s["thought"] + s["said"]
        out.write(json.dumps({"id": s["req"]["id"], "text": s["all"], "num": {"finish": why, "tokens": n, "think_tokens": s["thought"], "think_cut": s["cut"], "prompt_tokens": len(s["tokens"]) - n,
                                                                         "seconds": round(time.time() - s["t0"], 2), "tps": 0.0, "logp": round(s["logp"] / s["said"], 4) if s["said"] else None}}, ensure_ascii=False) + "\n")

    threading.Thread(target=listen, daemon=True).start()
    out.write(json.dumps({"ready": True}) + "\n")
    while True:
        while len(live) < width and (not new.empty() or not live):
            begin(new.get())
        step = gen.next_generated()
        lps = mx.stack([r.logprobs[r.token] for r in step]).tolist() if step else []  # one evaluation for all of them
        for r, lp in zip(step, lps):
            s = live.get(r.uid)
            if s is None:
                continue
            piece = ""
            if r.finish_reason != "stop":
                s["tokens"].append(r.token)
                s["detok"].add_token(r.token)
                piece = s["detok"].last_segment
                s["text"] += piece
                s["all"] += piece
            if s["think"]:
                s["thought"] += 1
                if worker.THINK_END in s["text"]:
                    s["think"], s["text"] = False, s["text"].split(worker.THINK_END, 1)[1]
                elif s["req"].get("think_budget") and s["thought"] >= s["req"]["think_budget"] and not r.finish_reason:
                    cache, read = gen.remove([r.uid], return_prompt_caches=True)[r.uid]
                    live.pop(r.uid)
                    extra = m.encode(worker.THINK_CUT)
                    s.update(think=False, text="", cut=True)
                    s["all"] += worker.THINK_CUT
                    # what the cache has not read yet: the last token drawn, then the closing words
                    behind = s["tokens"][-1:] if len(read) < len(s["tokens"]) - s.get("base", 0) else []
                    s["tokens"] += extra
                    s["detok"] = m.tok.detokenizer
                    put(s, (behind or s["tokens"][-len(extra) - 1:-len(extra)]) + extra, cache)
                    continue
            else:
                s["said"] += 1
                s["logp"] += lp
            stop = not s["think"] and any(x in s["text"] for x in s["req"].get("stop") or [])
            loop = not s["think"] and "\n" in piece and worker.looping(s["text"])
            if r.finish_reason or stop or loop or s["said"] >= int(s["req"].get("max_tokens", 800)):
                if not r.finish_reason:
                    gen.remove([r.uid])
                s["detok"].finalize()
                s["all"] += s["detok"].last_segment
                end(r.uid, "stop" if stop or r.finish_reason == "stop" else "loop" if loop else "length")


class Pool:
    """generate() as vint.neural.client.Client's, for many threads at once."""

    def __init__(self, engine, width=8):
        from vint.neural import registry
        self.p = subprocess.Popen(["nice", "-n", "5", registry.python(), "-u", os.path.abspath(__file__), engine.path, str(width)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=open(os.environ.get("VINT_POOL_LOG", os.devnull), "w"), text=True, encoding="utf-8", bufsize=1)
        assert json.loads(self.p.stdout.readline() or "{}").get("ready"), "the model did not start"
        self.lock, self.n, self.waiting, self.dead = threading.Lock(), 0, {}, False
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            m = json.loads(line)
            box, got = self.waiting.pop(m["id"])
            got.update(m)
            box.set()
        self.dead = True
        for box, _ in list(self.waiting.values()):
            box.set()

    def generate(self, messages, on_text=None, max_seconds=None, **options):
        box, got = threading.Event(), {}
        with self.lock:
            self.n += 1
            self.waiting[self.n] = (box, got)
            self.p.stdin.write(json.dumps({"id": self.n, "messages": messages, **options}, ensure_ascii=False) + "\n")
        box.wait()
        if "text" not in got:
            raise RuntimeError("the model's process stopped")
        return got["text"], got["num"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=20)


if __name__ == "__main__":
    serve(sys.argv[1], int(sys.argv[2]))
