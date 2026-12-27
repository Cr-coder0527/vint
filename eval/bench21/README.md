# Vint 2.1 bench — 5,000 scenarios, 2,000 of them sealed

Evaluation only: nothing here may go into a training corpus, a fine-tuning set or a tokenizer sample.

| Part | Scenarios | Who can read it | Used for |
|---|---|---|---|
| Development (`dev.jsonl`, built by `build_dev.py`) | 3,000 | everyone | measuring each change before and after |
| Reserved (`runs/vint21/sealed/reserved.enc`, outside git) | 2,000 | nobody until the final evaluation | one final measurement of Vint 2.1 against the frozen Vint 2.0 (`vint-2.0-ref`) |

## Rules

- The reserved part is encrypted with a passphrase that only its owner knows and types in their own terminal
  (`seal.py`). Neither the scenarios, nor the seed that drew them, nor the generator that wrote them are readable
  during development: all three are inside the encrypted bundle.
- No module of Vint and no bench runner reads the sealed files (`tests/test_bench21_seal.py` checks it).
- The two parts share no problem family and no sentence pattern: sealing refuses any overlap, and reports only
  counts, never a reserved scenario.
- A change is kept only if it helps on the development part beyond the scenario that prompted it. Fixing one
  scenario with one rule is not an improvement.
- Fingerprints (SHA-256 of the plain bundle, of the encrypted file, of the generator, of the human files, of this
  tool and of the format, of the development part at sealing time) are kept in `MANIFEST.json`.
- Grading reads only the visible text of the answer, the same way for the engine and for the model.

## Scenario format

See `schema.py`. One JSON object per line: `id`, `lang` (`fr`/`en`), `axis` (`understanding`, `reasoning`,
`generalisation`, `incident`, `model`, `honesty`), `family`, `turns` (the user's messages), `expect` (`num`/`nums`
with `tol`, `any`, `all`, `none`, `zero`, `abstain`, `ask`, `reject`, `first`, `yes` (a closed question answered yes or no, read from the statement), and `parts`: one expect per
sub-question, all of which must pass; the share of parts answered is reported too), `meta`.

## Scenarios written by people

A YAML list; `id`, `axis` and `family` may be left out. Examples (these two are public, so they are not part of
the reserved set):

```yaml
- lang: fr
  question: "Mon PC a l'adresse 169.254.23.7 et n'accède à rien. Pourquoi ?"
  expect:
    any: [dhcp]

- lang: en
  axis: incident
  turns:
    - "Users say the intranet is slow since this morning."
    - "ping to the intranet server: 0% loss, 2 ms. Big downloads stall at about 1.4 MB and never finish."
  expect:
    any: [mtu, fragmentation, pmtud]
```

The file is sealed with the generated scenarios (`seal.py seal --human FILE`) and counts in the 2,000.

## Development part and grading

- `build_dev.py` builds `dev.jsonl` (3,000 scenarios, 17 families, fixed seed 2101): every expected value is computed by
  the builder, and each family has several sentence structures in French and English.
- `grade.py` grades an answer on its visible text, with no import from Vint; `training/bench21.py` runs an arm
  (engines alone, the hybrid system, or the model with the engines off) and prints the grades side by side.

