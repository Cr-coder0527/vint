# SPDX-License-Identifier: AGPL-3.0-only
"""Write QUESTIONS.md: every question, how many answers it has, and a link
that opens GitHub's editor with the answer file already started.

    python3 tools/board.py            write QUESTIONS.md
    python3 tools/board.py --check    fail if QUESTIONS.md is not up to date

The workflow .github/workflows/board.yml runs it after every change on main,
so the counts follow the answers that are merged.
"""
import argparse
import os
import sys
from urllib.parse import quote

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "https://github.com/NycolazSec/vint"
TOPICS = {
    "basics": "Basics / Bases",
    "transport": "Transport (TCP, UDP)",
    "routing-dns": "Routing and DNS / Routage et DNS",
    "crypto": "Cryptography / Cryptographie",
    "security": "Security / Sécurité",
    "radio": "Radio (Wi-Fi, 4G, 5G)",
    "access-control": "Access control / Contrôle d'accès",
}
TEMPLATE = """---
question: {id}
author: YOUR-GITHUB-LOGIN
lang: {lang}
written-by-me: yes
---
Replace this line with your answer, in your own words (200 to 5,000 characters).
"""


def questions():
    out = []
    qdir = os.path.join(ROOT, "questions")
    for name in sorted(os.listdir(qdir)):
        if name.endswith(".yaml"):
            with open(os.path.join(qdir, name), encoding="utf-8") as f:
                out.append(yaml.safe_load(f))
    return out


def answers(qid):
    d = os.path.join(ROOT, "answers", qid)
    return sorted(n[:-3] for n in os.listdir(d) if n.endswith(".md")) if os.path.isdir(d) else []


def link(q):
    path = f"qa/answers/{q['id']}/YOUR-GITHUB-LOGIN.md"
    value = TEMPLATE.format(id=q["id"], lang=q["lang"])
    return f"{REPO}/new/main?filename={quote(path)}&value={quote(value)}"


def render():
    qs = questions()
    done = [q for q in qs if answers(q["id"])]
    people = sorted({a for q in qs for a in answers(q["id"])}, key=str.lower)
    lines = [
        "# Questions waiting for an answer",
        "",
        "<!-- Written by qa/tools/board.py: do not edit by hand. -->",
        "",
        f"**{len(done)} of {len(qs)} questions have an answer**, written by "
        f"{len(people)} {'person' if len(people) == 1 else 'people'}.",
        "",
        "Pick one, click **Answer**: GitHub opens its editor with the file already started.",
        "Replace `YOUR-GITHUB-LOGIN` twice (in the file name and in `author:`), write your",
        "answer in your own words, and propose the change. No git needed, nothing to install.",
        "**You can answer in English** even when the question is in French: set `lang: en`.",
        "The rules are short: [CONTRIBUTING.md](CONTRIBUTING.md).",
        "",
        "*Choisissez une question, cliquez sur **Answer** : GitHub ouvre son éditeur avec le fichier",
        "déjà commencé. Remplacez `YOUR-GITHUB-LOGIN` deux fois, écrivez votre réponse avec vos",
        "propres mots et proposez la modification. Vous pouvez répondre en anglais (`lang: en`).",
        "Les règles : [CONTRIBUTING.md](CONTRIBUTING.md).*",
        "",
    ]
    for topic, title in TOPICS.items():
        tq = [q for q in qs if q["topic"] == topic]
        if not tq:
            continue
        lines += [f"## {title}", "", "| Question | Answers | |", "|---|---|---|"]
        for q in tq:
            n = len(answers(q["id"]))
            text = q["question"].replace("|", "\\|")
            lines.append(f"| `{q['id']}` {text} | {n or '—'} | [Answer]({link(q)}) |")
        lines.append("")
    if people:
        lines += ["## They taught Vint / Ils ont appris à Vint", "",
                  ", ".join(f"[@{p}](https://github.com/{p})" for p in people), ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    path = os.path.join(ROOT, "QUESTIONS.md")
    text = render()
    if a.check:
        with open(path, encoding="utf-8") as f:
            if f.read() != text:
                sys.exit("QUESTIONS.md is out of date: run python3 tools/board.py")
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


if __name__ == "__main__":
    main()
