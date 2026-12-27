# Questions answered by people

Questions about networks and security, answered by people, for **Vint**:
the offline assistant of [tcpcat](https://github.com/NycolazSec/tcpcat).

> **About ten minutes, from your browser:** pick a question in
> [QUESTIONS.md](QUESTIONS.md) (each one is also a
> [good first issue](https://github.com/NycolazSec/vint/labels/good%20first%20issue)),
> click **Answer**, write what you would tell a colleague, in English or
> French, and propose the change.

Vint is a small language model trained from scratch, on a laptop, from the
RFCs and Wikipedia. It learns to explain networks and security from this
folder: each question is a prompt, and **Vint learns to write the answers
people contribute here.** That is why every answer must be written
by a person, not by an AI.

## What is here

| Path | What it is |
|---|---|
| `qa/questions/<id>.yaml` | a question, the other ways people ask it (`variants`), its topic and language |
| `qa/answers/<id>/<github-login>.md` | one person's answer to that question; several people can answer the same one |
| `qa/tools/check.py` | checks the format; runs on every pull request |

The first 66 questions, in French, were drafted with the help of an AI
assistant. They are only prompts: Vint does not learn to write them. The
answers are what it learns, so they must be human.

Vint will be published once enough questions have good answers. Everyone
whose answer is used is credited.

## Contribute

**The quickest way, from your browser:** open [QUESTIONS.md](QUESTIONS.md),
pick a question and click **Answer**. GitHub opens its editor with the file
already started; write your answer in your own words and propose the
change. No git, nothing to install, about ten minutes. **French or
English**: answer in the language you write best, whatever the question's.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the rules. With git:

1. Pick a question in [`qa/questions/`](questions).
2. Write `qa/answers/<question id>/<your GitHub login>.md`, in your own words.
3. Commit with a sign-off (`git commit -s`) and open a pull request.

How many questions have an answer:

```bash
python3 qa/tools/check.py --stats
```

## License

Questions and answers: [CC BY 4.0](LICENSE). `tools/`:
[AGPL-3.0-only](tools/LICENSE).

---

## En français

Des questions sur les réseaux et la sécurité, avec des réponses écrites par
des humains, pour **Vint**, l'assistant hors ligne de
[tcpcat](https://github.com/NycolazSec/tcpcat). Vint apprend à écrire les
réponses de ce dossier : chaque réponse doit donc être écrite par une
personne, pas par une IA.

Le plus rapide, depuis votre navigateur : ouvrez [QUESTIONS.md](QUESTIONS.md),
choisissez une question et cliquez sur **Answer**. GitHub ouvre son éditeur
avec le fichier déjà commencé.

Avec git : choisissez une question dans [`questions/`](questions),
écrivez votre réponse dans `answers/<id de la question>/<votre identifiant GitHub>.md`
avec vos propres mots, signez votre commit (`git commit -s`) et ouvrez une
pull request. Tout est expliqué dans [CONTRIBUTING.md](CONTRIBUTING.md).
