# Evaluation sets — never train on them

Everything in this folder is for measuring Vint only. None of it may go into
a training corpus, a fine-tuning set or a tokenizer sample: a model that has
seen the questions would be measured on recall, not understanding.

- `bench21/`: the Vint 2.1 bench, 3,000 development scenarios and 2,000 sealed ones
  (encrypted with a passphrase only the owner types, outside git, see `bench21/README.md`). The sealed part is
  read once, for the final evaluation; no Vint module may read it.
- `retrieval_concepts.jsonl`: a protocol name and the RFCs that define it
  (written once, before any measurement; not to be edited to raise a score).
- `network300.jsonl`: the independent benchmark (300 questions, see
  `training/bench_network.py`).
- `regressions.jsonl`: the questions that failed in production (2026-12-23),
  kept apart from the benchmark.
- `math500.jsonl`: 500 maths exercises, primary school to BTS; the references are
  computed by `build_math.py` with its own code, not with Vint's solver.
- `reasoning.jsonl`: 164 network, maths and logic problems with the data to
  extract (`build_reasoning.py`).
- `heldout.jsonl`, `heldout2.jsonl`, `heldout3.jsonl`: exercises written after
  the solver was frozen, to measure how it does on wordings it has not seen.
  **Only the first pass counts**: 117/142, 97/122 and 112/138. The solver was
  then corrected with them, so a later 100 % says nothing about new questions.
- `diag.jsonl`: network faults to diagnose, built by `build_diag.py` (seed fixed,
  no Vint code): a working configuration, then one or several known faults put
  in, so the expected cause is known by construction; also working setups,
  ambiguous and incomplete messages. `diag-plan.json` gives the count written
  per category against the target of 1,000 (IPv6, VLAN and MTU come later).
  Each scenario is in the `dev` part (30 %) or the `test` part: only the dev
  failures may be looked at to correct the engine; the test part is only
  measured (`training/bench_diag.py`). **Only the first pass of each new
  category counts** as a measure of how the engine does on unseen cases.
  First pass, 2026-12-24, test part (380 scenarios): main cause 286 right
  before the corrections, 338 after them (corrected on the dev part only);
  10 false certainties left, all where a probable gateway fault came before
  a certain DNS fault. The rule "the cause upstream comes first" then gave
  348 and 0, but that second figure was taken after seeing the first. The
  dev and test parts share the same sentence templates: the test part shows
  the reasoning on cases never looked at, not the reading of new wordings.
- `diag.jsonl`, 2026-12-24, second batch: 150 scenarios written before their
  rules (DNS: local resolver 127.0.0.53 down, a server that answers wrongly,
  the hosts file, a missing search domain; DHCP: full pool computed against the
  devices, a second DHCP server, a gateway outside the network given by DHCP,
  no relay for a new VLAN; routing: missing return route, overlapping networks,
  a private network routed without NAT). Drawn after the older ones, which keep
  their text and split (700 in all, 488 test). First pass on their 108 test
  scenarios, before any rule: main cause 11/108 (only the outside gateway given
  by DHCP, already known), 9 false certainties (all "no lease, certain" put
  before the missing relay).
- `converse.jsonl`: 200 troubleshooting conversations of 3 to 10 messages, built
  by `build_converse.py` (seed 20261225, no Vint code): one or several faults put
  in a known network, a first message without settings (or with them, for the
  experienced users), then a simulated user (`training/bench_converse.py`) who
  answers Vint's questions from that network, applies the fixes asked for and
  says whether the problem is gone. Beginners and experienced users, Linux,
  Windows and macOS outputs, contradictions, configuration changes, several
  faults at once, and conversations kept as plain text only (the memory read
  again from the messages). Measured: resolution, false resolutions, faults
  found, false certainties, useless questions, repetitions, answers with more
  than two questions, the state said, context retention. 68 `dev`
  conversations may be looked at; the 132 `test` ones are only measured.
  First pass, 2026-12-24, test part: 65/132 resolved, 9 false resolutions,
  0 false certainties; after corrections made on the dev part only: 129/132,
  0 false resolutions, 0 false certainties. Limits: the simulated user answers
  from the question's key (it is not fooled by a badly worded question), and
  the openings and the simulator were written by the same author as the engine.
  **Never train on it.**
- `bench_diag.py`: since 2026-12-24 the system is only required in the commands
  of a scenario whose message names it or shows its output; before, an answer
  giving the commands of every system for an unnamed system was counted wrong.
- `scan_interpret.jsonl`: 300 questions on scan results (nmap text, XML and
  grepable, masscan, CSV, ss, netstat, prose; several machines, port ranges,
  analyses), built by `build_scan.py` with its own service table and rules, no
  Vint code; `dev` 102 / `test` 198 (`training/bench_scan.py`). First pass,
  2026-12-24, test part, without the model: extraction 100 %, calculation
  94.3 %, context 100 %, recommendations 100 %, uncertainty 100 %, writing
  99.8 %; after corrections made on the dev part only, 100 % on each. The
  exposure, intent and recommendation rules of the builder follow the same
  specification as Vint's (only the service table is written apart): those
  scores measure conformity to it, not judgement. On 2026-12-24 the writing
  check was made stricter (French words such as card names, and French
  spacing before ";" and ":", in English answers): the earlier run scored
  95.8 % on it, the corrected code 100 %.
- `query_wordings_1.py`, `query_wordings_2.py`: questions for the analytic
  query engine (counts, sets, shares, ranks, comparisons, hypotheses) on scans
  generated afresh, with answers computed apart with plain sets. First set (25
  forms x 6 scans), written after the engine: **first pass 85/150**. Second set
  (30 new forms x 6 new scans), written after the corrections made with the
  first: **first pass 148/180** as scored; 3 of the failures were the scorer's
  (CSV names the machines by address), so 151/180, of which 7 came from a wrong
  reading that happened to give the right value: 144/180 read and answered
  right. Both sets were then used to correct the engine.
- `checker.jsonl`, `checker2.jsonl`: correct explanations and the same with an
  error, for the checker. The second was written after the checker was frozen:
  first pass 17/20 correct ones let through, 5/20 wrong ones stopped.

The questions and expected facts were written with an AI assistant for
testing only (the user's rule: AI-written files are kept for tests only).
`tests/test_eval_isolation.py` checks that no question of the sets that
measure the model (`network300.jsonl`, `regressions.jsonl`) appears in the
training examples, and that no training script reads this folder
(`VINT_FULL_ISOLATION=1` also searches the text corpora, several GB).

On 2026-12-23, before any model run on it, 13 questions of `network300.jsonl`
were reworded (field `reworded`) because their first wording was, word for
word or nearly, a question of the old fine-tuning files `data/sft*.jsonl`
(which trained the `big-sft2` weights). Their subjects and expected facts did
not change. The topics still overlap with those old files (basic networking
questions): a measure of `big-sft2` on the fundamental questions partly
measures recall.
- `bench2.jsonl`: Vint Benchmark 2.0, 2,000 new questions and scenarios in 14
  categories (fundamentals 200, IPv4/IPv6 calculations 200, diagnostics 200,
  analysis of network data 200, statistics 150, comparisons over time 150,
  routing 150, simulations 150, conversations 150, false premises 100,
  ambiguous 100, rare cases 100, familiar writing 100, impossible 50), built by
  `build_bench2.py` (seed fixed, no Vint code: ipaddress, statistics, tcpcat's
  dictionary as data, its own graph search). Scored by `training/bench2.py`.
  It has no dev part: it is **never** used to correct the code. First pass,
  2026-12-25, engine only (no model): 959/2000 on the code before Vint 2.0
  (f978642), 1399/2000 on 4a85074; items left to the model: 833 and 485. It was
  written on the same day as the analysis, simulation and familiar-writing
  readers, by the same author: those three categories measure coverage of what
  was built, not how the engine does on wordings nobody planned. The model run
  (`--model --needs model`) is still to be made.
  The grader of that first pass was wrong on 97 items, never on the engine's
  side: English thousands ("16,777,214"), French decimals ("42,346"), the
  typographic minus, a nothing said in words ("No closed port", "**0 ports**")
  and "(4 communication" required as a whole word inside "communications".
  The grader was fixed and those 97 expectations rewritten in form only
  (`zero`, `sub`): the questions and the true values are byte for byte the
  same. Scored again: 1012/2000 before Vint 2.0, 1489/2000 on 4a85074 and on
  41b94a8. The first-pass numbers above are kept as they were.
  The first model run showed two more grader faults, fixed the same way: a
  port written "10256/tcp" was not read as a number, and the French names
  of tcpcat's dictionary (NameFR) were not among the accepted names (34
  expectations gained them; the questions are unchanged).
  Model runs draw with a seed fixed per item (`--seed`, mixed with the item's
  id: the order of the items and the items left out change nothing). Several
  passes with other seeds measure how much the model's score really moves:
  `bench2.py vary run1 run2 run3`. `bench2.py perf` gives the latency (mean,
  median, P95, P99) and the tokens generated a second; `bench2.py audit`
  counts the wrong answers declared verified, the abstentions (justified when
  the item has no answer or lacks a datum), the answers breaking a
  mathematical or protocol constraint (vint/constraints.py, recomputed on the
  text) and the partially right ones. `bench_family.py --seed` (default 1)
  and `bench_unknown_ports.py --model-seed` (default 1, through `VINT_SEED`)
  fix the model's draws per scenario the same way.
- `described-dev.jsonl` (12), `described-dev2.jsonl` (20), `described-dev3.jsonl`
  (24) and `described-hidden.jsonl` (24): networks told in sentences, in French
  and English, with the devices, links and tunnels a correct drawing has. They
  measure how Vint Atlas reads a description (`training/bench_described.py run`
  then `score`; `--profile none` is the exact reader alone). The dev sets are
  read and tuned on, so their scores say nothing about new descriptions, except
  the first measure of a set made before anybody read it. The hidden set was
  written by another author (Codex) and is **never** read: only its totals are
  looked at, no `--details`, no run output opened. Each measure on it is
  counted in the reports, since repeated measures wear it out too.
- `training/bench_open.py` runs an open model (`vint/neural`) on `bench2`,
  `network300` or any file of the same shape, alone (`--arm alone`) or inside
  the whole of Vint (`--arm hybrid`). `--parallel 8` answers several questions
  together (`training/open_pool.py`): right for the grades, wrong for the times.
  Times and memory are measured apart, with `--parallel 1`.
