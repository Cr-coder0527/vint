# The neural models behind the profiles

Spark, Pulse and Nova write with Vint's own model (69M parameters, trained
from scratch). Astral and Zenith write with an open model, Qwen3.5-9B in
4 bits, run on this machine by mlx-lm in a process of its own. The exact
engines, the tools, the documents and the checks are the same for all five,
and every calculation stays with the engines.

A profile never answers with another model than the one it names. When the
open model cannot run (files missing, not enough memory, failed load), the
answer says so and nothing is written in its place.

## Files

| File | What it holds |
|---|---|
| `vint/models/engines.json` | the models: folder, license, origin, revision, SHA-256 of the weights, sampling |
| `vint/models/<profile>/<version>/model.json` | a profile: its `engine`, its reasoning `levels`, its time limit |
| `vint/models/registry.json` | the version of each profile in use |

The open model lives in `$VINT_ENGINES` (default `~/.cache/vint/engines`), in
the folder `engines.json` names, next to `.venv-open`, a Python environment
with `mlx-lm`. Nothing is downloaded by Vint: put the files there and compare
their SHA-256 with `engines.json`.

## Changing the model

- For one run: `VINT_ENGINE_ZENITH=qwen3.5-4b` (or `VINT_ENGINE_ASTRAL=...`).
- For good: the `engine` of the profile's `model.json`.
- Another model: a new entry in `engines.json`, with its license, origin and
  hashes, for an architecture mlx-lm knows. Its chat format comes from its own
  tokenizer; tool calls are read in Qwen's format
  (`vint/neural/writer.py`, `split`), to adapt for another family.

## Going back

`"current": "1.0"` for `astral` and `zenith` in `registry.json` gives back the
profiles written by Vint's own model, whose weights are never touched.
`VINT_ENGINE_ZENITH=vint-69m` does the same for one run.

## Memory and time

The model is loaded by the first question that needs it, and leaves the memory
after ten minutes without one (`VINT_ENGINE_IDLE`, in seconds). Only one open
model is loaded at a time. The Stop button and the time limit hold for the
whole answer: loading, reading, tools and writing.
