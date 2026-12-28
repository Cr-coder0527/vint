"""The tokens an open model does not see: words it can neither read back nor go on from.

A few rows of a model's vocabulary can be damaged. The model still writes such a token, does not see that it did, and
writes it again ("généralement généralement") or goes on with anything ("un mécan permet"). The list goes to
vint/neural/blind.json; the worker (vint/neural/worker.py) spells these words with other tokens. Once for each model,
with the interpreter that has mlx-lm:

    <engines>/.venv-open/bin/python training/blind_tokens.py <engines>/qwen3.5-9b-4bit data-rag/rag.sqlite out.json [seeds.json]

1. Copying. Every token of letters after a space that the local documents use ten times or more is written twice, and the
   model must write it a third time: a healthy one comes out near 1. Pieces of words are tried like words (" mécan").
   A token without a space before it cannot be tried so: a list makes the model expect a space.
2. The rows. The damaged rows look like each other and like nothing else: the ones that failed give the direction, and
   the whole vocabulary is compared with it. This finds the others (".radius", "PING"), whatever their form.
3. The words found by the rows and never tried are copied too: the share that fails says whether 2 was right.

seeds.json: tokens that failed 1 in an earlier run, which is then left out."""
import collections
import json
import re
import sqlite3
import sys
import time

import mlx.core as mx
import numpy as np
from mlx_lm import load

LEAST = 0.05  # probability of copying a token that has just been written twice
OFTEN = 10  # times the documents use it
PIECE = re.compile(r" [^\W\d_]{2,}")
ALIKE = 0.15  # a failed token whose row looks like none of the others failed for another reason (a language it knows badly)


def used(db, tok):
    """{token: times} over the local documents."""
    n, c = collections.Counter(), sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = c.execute("SELECT body FROM p")
    while batch := [b or "" for (b,) in rows.fetchmany(2000)]:
        for ids in tok(batch, add_special_tokens=False)["input_ids"]:
            n.update(ids)
    return n


def alike(rows, seeds):
    """The tokens whose rows look like those of the seeds: (tokens, the least similar one kept, the most similar one left)."""
    x = (rows - rows.mean(0)) / (rows.std(0) + 1e-6)
    x /= np.linalg.norm(x, axis=1, keepdims=True) + 1e-6

    def near(ids):
        """How much each row looks like these ones, itself left out."""
        v = x[ids].sum(0)
        got = x @ v / np.linalg.norm(v)
        for i in ids:
            got[i] = x[i] @ (v - x[i]) / np.linalg.norm(v - x[i])
        return got
    if len(seeds) < 3:
        return [], 0.0, 0.0
    first = near(seeds)
    kept = [i for i in seeds if first[i] > ALIKE]
    if len(kept) < 3:
        return [], 0.0, 0.0
    for _ in range(8):
        p = near(kept)
        found = np.where(p > 0.75 * np.median(p[kept]))[0].tolist()
        if found == kept:
            break
        kept = found
    return kept, float(p[kept].min()), float(np.delete(p, kept).max())


def main():
    path, db, out = sys.argv[1:4]
    mx.set_cache_limit(256 * 1024 * 1024)
    model, tok = load(path)
    lm = model.language_model if hasattr(model, "language_model") else model
    head = lm.lm_head if "lm_head" in lm else lm.model.embed_tokens.as_linear
    enc = lambda s: tok.encode(s, add_special_tokens=False)  # noqa: E731
    lead, sep = enc("Recopie le même mot trois fois.\n«"), enc(" ;")

    def copies(ids, before, size):
        """P(the token) after it was written twice."""
        got = {}
        for k in range(0, len(ids), size):
            some = ids[k:k + size]
            h = lm.model(mx.array([before + [i] + sep + [i] + sep for i in some]))[:, -1]
            p = mx.softmax(head(h).astype(mx.float32), axis=-1)[mx.arange(len(some)), mx.array(some)]
            got.update(zip(some, p.tolist()))
        return got
    t0 = time.time()
    if len(sys.argv) > 4:
        failed = sorted({enc(w)[0] for w in json.load(open(sys.argv[4], encoding="utf-8")) if len(enc(w)) == 1})
        print(len(failed), "seeds")
    else:
        tried = [i for i, k in used(db, getattr(tok, "_tokenizer", tok)).items() if k >= OFTEN and PIECE.fullmatch(tok.decode([i]))]
        doubt = [i for i, p in copies(tried, [], 64).items() if p < 0.3]
        failed = [i for i, p in copies(doubt, lead, 16).items() if p < LEAST]
        print(f"{len(tried)} tokens copied, {len(failed)} failed: {[tok.decode([i]) for i in failed]}", flush=True)
    n = len(tok)
    rows = np.concatenate([np.array(lm.model.embed_tokens(mx.arange(k, min(k + 8192, n))).astype(mx.float32)) for k in range(0, n, 8192)])
    kept, least, other = alike(rows, failed)
    print(f"{len(kept)} rows alike of {n} (the least alike {least:.2f}, the nearest of the others {other:.2f})")
    words = [i for i in kept if PIECE.fullmatch(tok.decode([i]))]
    print(f"copied: {sum(p < LEAST for p in copies(words, lead, 16).values())} of {len(words)} fail")
    json.dump([tok.decode([i]) for i in kept], open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"{path.rstrip('/').split('/')[-1]}: {len(kept)} blind, {time.time() - t0:.0f} s")


if __name__ == "__main__":
    main()
