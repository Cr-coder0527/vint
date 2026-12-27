"""One open model (mlx-lm), in a process and a Python environment of its own.

vint/neural/client.py starts it with the interpreter that has mlx-lm; this file therefore imports nothing of
Vint. One JSON object per line on stdin and stdout; no network port. When Vint goes away stdin closes and the
process ends, which gives the memory back whatever happened.

  in   {"op": "generate", "id": 1, "messages": [...], "tools": [...], "think": true, "think_budget": 800,
        "max_tokens": 900, "temp": 0.6, "top_p": 0.95, "top_k": 20, "seed": 1, "stop": ["</tool_call>"],
        "max_seconds": 120}
       {"op": "cancel", "id": 1}      {"op": "quit"}
  out  {"ready": true, ...}  {"id": 1, "text": "..."}  {"id": 1, "done": true, "finish": "stop", ...}
       {"id": 1, "error": "..."}

The conversation is written with the model's own chat template (tokenizer.apply_chat_template), never by hand.
"""
import argparse
import copy
import json
import os
import queue
import sys
import threading
import time

THINK_END = "</think>"
# Qwen's own way to close a reasoning that reaches its budget: the model then answers from what it has
THINK_CUT = "\n\nConsidering the limited time by the user, I have to give the solution based on the thinking directly now.\n</think>\n\n"
# the tokens a model does not see: it writes them and does not know that it did (training/blind_tokens.py finds them)
BLIND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "blind.json")
PREFIXES = 3  # conversation starts (system prompt and tools) kept ready, the most recent ones
CHUNK = 512


class Late(Exception):
    pass


class Cancelled(Exception):
    pass


def blind_of(path):
    """The tokens this model is blind to, as text; none for a model that was not tested."""
    try:
        with open(BLIND, encoding="utf-8") as f:
            return json.load(f).get(os.path.basename(os.path.normpath(path)), [])
    except (OSError, ValueError):
        return []


def respell(words, encode):
    """{token: the pieces that say the same}, for the words that are one token: the fewest pieces, none of them blind.
    No piece for a single character: it is never written, and read as it is."""
    one = {}
    for w in words:
        ids = encode(w)
        if len(ids) == 1:
            one[ids[0]] = w
    out = {}
    for i, w in one.items():
        ways = [encode(w[:k]) + encode(w[k:]) for k in range(1, len(w))]
        out[i] = min((x for x in ways if not set(x) & set(one)), key=len, default=[i])
    return out


class Model:
    def __init__(self, path):
        import mlx.core as mx
        from mlx_lm import load
        self.mx = mx
        mx.set_cache_limit(512 * 1024 * 1024)  # buffers MLX keeps for reuse: bounded, the Mac has other work
        self.model, self.tok = load(path)
        self.prefixes = []  # [(tokens, cache)]
        self.last = None  # (tokens, cache) of the last answer: a tool's result continues it
        self.blind = respell(blind_of(path), self.raw)
        self.never = [self._never] if self.blind else None
        self.bias = None

    def raw(self, text):
        return self.tok.encode(text, add_special_tokens=False)

    def encode(self, text):
        """The text as tokens the model sees: a word it is blind to is given in other pieces."""
        out = []
        for i in self.raw(text):
            out += self.blind.get(i, (i,))
        return out

    def _never(self, tokens, logits):
        """A blind token is never written: the word comes in other pieces, that the model reads back."""
        if self.bias is None:
            self.bias = self.mx.zeros(logits.shape[-1:], dtype=logits.dtype)
            self.bias[self.mx.array(list(self.blind))] = -float("inf")
        return logits + self.bias

    def render(self, req):
        extra = {"tools": req["tools"]} if req.get("tools") else {}
        text = self.tok.apply_chat_template(req["messages"], add_generation_prompt=True, tokenize=False,
                                            enable_thinking=bool(req.get("think")), **extra)
        return text + (req.get("think_start") or "" if req.get("think") else "")  # the first words of its reasoning

    def _feed(self, tokens, cache, check):
        for i in range(0, len(tokens), CHUNK):
            check()
            self.model(self.mx.array(tokens[i:i + CHUNK])[None], cache=cache)
            self.mx.eval([c.state for c in cache])

    def start(self, text, check):
        """(tokens still to read, cache, how many were already read): the last answer's state when the
        prompt continues it, else the state after the system prompt and the tools, else nothing."""
        from mlx_lm.models.cache import make_prompt_cache
        cut = text.find("<|im_start|>user")
        head, tail = (self.encode(text[:cut]), self.encode(text[cut:])) if cut > 0 else ([], self.encode(text))
        tokens = head + tail
        if self.last is not None:
            seen, cache = self.last
            self.last = None  # its cache is about to change, or to be dropped
            if len(seen) < len(tokens) and tokens[:len(seen)] == seen:
                return tokens, tokens[len(seen):], cache, len(seen)
        if not head:
            return tokens, tokens, make_prompt_cache(self.model), 0
        kept = next((p for p in self.prefixes if p[0] == head), None)
        read = len(head)
        if kept is None:
            cache = make_prompt_cache(self.model)
            self._feed(head, cache, check)
            kept, read = (head, cache), 0
        self.prefixes = [kept] + [p for p in self.prefixes if p is not kept][:PREFIXES - 1]
        return tokens, tail, copy.deepcopy(kept[1]), read

    def generate(self, req, emit, check):
        from mlx_lm import stream_generate
        from mlx_lm.sample_utils import make_sampler
        mx, t0 = self.mx, time.time()
        mx.reset_peak_memory()
        if req.get("seed") is not None:
            mx.random.seed(int(req["seed"]))
        sampler = make_sampler(temp=float(req.get("temp", 0)), top_p=float(req.get("top_p", 0)), top_k=int(req.get("top_k", 0)))
        thinking, stops = bool(req.get("think")), [s for s in req.get("stop") or [] if s]
        budget, left = int(req.get("think_budget") or 0), int(req.get("max_tokens", 800))
        until = t0 + float(req["max_seconds"]) if req.get("max_seconds") else None
        def reading(*_):
            check()
            if until and time.time() > until:
                raise Late()
            emit("")  # a long prompt takes a while: say it is being read

        tokens, todo, cache, reused = self.start(self.render(req), reading)
        prompt_tokens, first = len(tokens), None
        text, logp, answered, thought, finish, think_cut = "", 0.0, 0, 0, "", False
        while not finish:
            finish = "length"
            for r in stream_generate(self.model, self.tok, todo, max_tokens=(budget if thinking else 0) + left - answered,
                                     sampler=sampler, prompt_cache=cache, prompt_progress_callback=reading,
                                     **({"logits_processors": self.never} if self.never else {})):
                check()
                first = first or time.time()
                tokens.append(r.token)  # in the cache already: mlx-lm reads a token before it gives it
                text += r.text
                if r.text:
                    emit(r.text)
                if thinking:
                    thought += 1
                    if THINK_END in text:
                        thinking, text = False, text.split(THINK_END, 1)[1]
                    elif budget and thought >= budget and r.finish_reason != "stop":
                        finish = ""  # too long: closed below, then the answer is written
                        break
                else:
                    answered += 1
                    logp += float(r.logprobs[r.token].item())
                if r.finish_reason == "stop" or not thinking and any(x in text for x in stops):
                    finish = "stop"
                    break
                if not thinking and "\n" in r.text and looping(text):
                    finish = "loop"
                    break
                if until and time.time() > until:
                    finish = "time"
                    break
                if answered >= left:
                    break
            if not finish:
                thinking, text, think_cut = False, "", True
                emit(THINK_CUT)
                todo = self.encode(THINK_CUT)
                tokens += todo
        self.last = (tokens, cache)
        end, said = time.time(), thought + answered
        return {"finish": finish, "prompt_tokens": prompt_tokens, "reused_tokens": reused, "tokens": said, "think_tokens": thought,
                "seconds": round(end - t0, 3), "first_token": round((first or end) - t0, 3),
                "tps": round((said - 1) / max(1e-6, end - first), 1) if first and said > 1 else 0.0,
                "logp": round(logp / answered, 4) if answered else None, "think_cut": think_cut,
                "memory": mx.get_active_memory() + mx.get_cache_memory(), "peak_memory": mx.get_peak_memory()}


def looping(text, times=4):
    """The same line written over and over: it would go on to the limit."""
    lines = [x.strip() for x in text[-2000:].split("\n")[:-1]][-times:]
    return len(lines) == times and len(lines[0]) >= 8 and len(set(lines)) == 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("path")
    a = ap.parse_args()
    out = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)  # what a library prints must not be read as a message
    lock = threading.Lock()

    def send(**m):
        with lock:
            out.write(json.dumps(m, ensure_ascii=False) + "\n")
            out.flush()

    jobs, cancelled = queue.Queue(), set()

    def listen():
        for line in sys.stdin:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("op") == "cancel":
                cancelled.add(m.get("id"))
            elif m.get("op") == "quit":
                break
            else:
                jobs.put(m)
        os._exit(0)  # asked to stop, or Vint is gone: nothing to save, the memory goes back at once

    threading.Thread(target=listen, daemon=True).start()
    t0 = time.time()
    try:
        model = Model(a.path)
    except Exception as e:
        send(ready=False, error=f"{type(e).__name__}: {e}")
        return 1
    send(ready=True, seconds=round(time.time() - t0, 1), memory=model.mx.get_active_memory(), pid=os.getpid())
    while True:
        req = jobs.get()
        rid = req.get("id")

        def check():
            if rid in cancelled:
                raise Cancelled()

        try:
            send(id=rid, done=True, **model.generate(req, lambda t: send(id=rid, text=t), check))
        except Cancelled:
            model.last = None
            send(id=rid, done=True, finish="cancelled")
        except Late:  # the time was spent reading the prompt
            model.last = None
            send(id=rid, done=True, finish="time", tokens=0, think_tokens=0)
        except Exception as e:
            model.last = None
            send(id=rid, error=f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    sys.exit(main())
