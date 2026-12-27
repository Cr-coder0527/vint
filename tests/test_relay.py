"""The automatic choice hands a question over when Vint's own model proves nothing (vint/relay.py), the open model
writes again only when something is held against it, and every number it cites leads to a source."""
import types

import pytest

from vint import family, relay, run_family
from vint.compose import Doc
from vint.neural import decide
from vint.reasoning import Result
from vint.tools import Tools


def result(status, text="t", problem=None, u=None):
    return Result([{"text": text}], status, "pulse", "low", [], 0, 0, 0.1, 0, None, 0, [], "fr", u, None, **({"problem": problem} if problem else {}))


NET = types.SimpleNamespace(main="dhcp", secondary=[], aspects=[])
NOTHING = types.SimpleNamespace(main=None, secondary=[], aspects=[])


@pytest.fixture
def scripted(monkeypatch):
    """answer_once() answers what the test says, by profile; the open model is said to be installed or not."""
    monkeypatch.setenv("VINT_RELAY", "on")
    asked, script = [], {}

    def once(brain, tools, history, q, model="auto", level=None, **k):
        pid = "pulse" if model in (None, "auto") else model
        prof = family.get(pid)
        asked.append((model, level, k.get("max_time")))
        if k.get("on_choice"):
            k["on_choice"](family.Choice(prof, level or prof.default_level, []))
        res = script[pid]
        history += [{"user": q}, {"assistant": res.segs}]
        return family.Choice(prof, level or prof.default_level, []), None, res
    monkeypatch.setattr(run_family, "answer_once", once)
    monkeypatch.setattr(relay, "target", lambda: family.get("astral") if script.get("installed", True) else None)
    return asked, script


def ask(**k):
    history = [{"user": "avant"}, {"assistant": [{"text": "oui"}]}]
    choice, _, res = run_family.answer_question(None, Tools("fr"), history, "Comment fonctionne le DHCP ?", **k)
    return choice, res, history


@pytest.mark.parametrize("status", sorted(relay.UNPROVEN))
def test_what_is_not_proven_is_handed_over_once(scripted, status):
    asked, script = scripted
    script.update(pulse=result(status, u=NET), astral=result("ok", "mieux"))
    told = []
    choice, res, history = ask(on_choice=lambda c: told.append((c.profile.id, list(c.why))))
    assert [a[0] for a in asked] == ["auto", "astral"] and choice.profile.id == "astral" and res.segs[0]["text"] == "mieux"
    assert res.relayed["from"] == "pulse" and res.relayed["status"] == status and res.relayed["kept"] == "astral"
    assert [t[0] for t in told] == ["pulse", "astral"] and "relais" in told[1][1][0]
    assert history[2:] == [{"user": "Comment fonctionne le DHCP ?"}, {"assistant": res.segs}]  # one turn, the one shown


@pytest.mark.parametrize("status", ["verified", "calculated", "chat"])
def test_what_is_proven_or_small_talk_stays(scripted, status):
    asked, script = scripted
    script.update(pulse=result(status, u=NET))
    choice, res, _ = ask()
    assert len(asked) == 1 and res.relayed is None


def test_a_profile_chosen_by_name_is_never_replaced(scripted):
    asked, script = scripted
    script.update(pulse=result("ok", u=NET))
    assert ask(model="pulse")[1].relayed is None and len(asked) == 1


def test_a_question_an_engine_answered_stays(scripted):
    asked, script = scripted
    script.update(pulse=result("clarify", problem=types.SimpleNamespace(), u=NET))
    assert ask()[1].relayed is None and len(asked) == 1


def test_not_without_the_model_nor_the_time_nor_when_turned_off(scripted, monkeypatch):
    asked, script = scripted
    script.update(pulse=result("ok", u=NET), installed=False)
    assert ask()[1].relayed is None
    script.update(installed=True)
    assert ask(max_time=5)[1].relayed is None
    script.update(astral=result("ok", "mieux"))
    assert ask(max_time=60)[1].relayed and asked[-1][0] == "astral" and asked[-1][2] <= 60
    assert ask()[1].relayed and asked[-1][2] == relay.LONGEST  # no limit given: it has one all the same
    monkeypatch.setenv("VINT_RELAY", "off")
    n = len(asked)
    assert ask()[1].relayed is None and len(asked) == n + 1


def test_what_vint_s_own_model_declines_goes_to_the_open_one(scripted):
    asked, script = scripted  # "la fibre est coupée dans ma rue": no word of it is a protocol, and there is something to say
    script.update(pulse=result("cannot_confirm", u=NOTHING), astral=result("ok", "je ne le vois pas"))
    assert ask()[1].relayed["status"] == "cannot_confirm" and asked[-1][0] == "astral"


def lead(**data):
    return types.SimpleNamespace(reader="host", data=data, text="**Oui**", diagnosis=None)


def test_a_rule_that_skipped_words_hands_over_and_says_which(scripted):
    asked, script = scripted
    script.update(pulse=result("judged", problem=lead(unread=["zone", "recursion"]), u=NET), astral=result("ok", "mieux"))
    choice, res, _ = ask()
    assert res.relayed["kept"] == "astral" and "« zone », « recursion »" in res.relayed["why"]
    script.update(astral=result("no_answer", ""))
    assert ask()[1].relayed["kept"] == "pulse"  # nothing better: what the rule found
    script.update(pulse=result("judged", problem=lead(unread=[]), u=NET))
    assert ask()[1].relayed is None  # every word was read


@pytest.mark.parametrize("verdict, answer, kept", [
    ("**Oui** : SMTP est fait pour ça.", "Non, ce n'est pas recommandé.", "pulse"), ("**Oui** : SMTP est fait pour ça.", "Oui, et refuse le relais.", "astral"),
    ("**Yes, provided you limit who can reach it**: DNS…", "No, not to everyone.", "astral"), ("**No**: RDP must not…", "Yes, it is fine.", "pulse"), ("**Oui** : SMTP est fait pour ça.", "Le port 25 reçoit le courrier.", "astral")])
def test_the_model_adds_to_a_verdict_and_never_turns_it_over(scripted, verdict, answer, kept):
    asked, script = scripted
    script.update(pulse=result("judged", verdict, problem=types.SimpleNamespace(reader="host", data={"unread": ["relayer"], "verdict": True}, text=verdict, diagnosis=None), u=NET), astral=result("ok", answer))
    assert ask()[1].relayed["kept"] == kept


def test_a_proven_answer_to_another_question_is_handed_over(scripted):
    assert relay.due(result("verified", u=NET), None, "on a 3 applis web au boulot et un seul reverse proxy devant, il sait comment a laquelle passer la requete ?")
    assert not relay.due(result("verified", u=NET), None, "à quoi sert le port 8006 ?")
    assert relay.due(result("chat", u=NET), None, "salut vint t'es réveillé ?") and not relay.due(result("chat", u=NET), None, "merci beaucoup !")


def test_the_first_answer_comes_back_when_the_second_has_none(scripted):
    asked, script = scripted
    script.update(pulse=result("sourced", "extrait", u=NET), astral=result("no_answer", "rien"))
    choice, res, history = ask()
    assert choice.profile.id == "pulse" and res.segs[0]["text"] == "extrait" and res.relayed["kept"] == "pulse"
    assert history[3]["assistant"][0]["text"] == "extrait" and len(history) == 4


# ------------------------------------------------------------------ one draft is enough when nothing is held against it
def test_a_second_draft_only_when_something_is_held_against_the_first():
    whole = types.SimpleNamespace(numbers=[{"finish": "stop"}])
    assert decide.enough(whole, [], False, "fr") and decide.enough(whole, [], False, "en")
    assert not decide.enough(whole, ["contredit"], False, "fr") and not decide.enough(whole, [], True, "fr")
    assert not decide.enough(types.SimpleNamespace(numbers=[{"finish": "length"}]), [], False, "fr")


# ------------------------------------------------------------------ citations
def doc(label, url, section="", kind="reference"):
    return Doc(label, label, section, "text", url, kind, "fr", 1.0, True)


DOCS = [(1, doc("Wikipédia (fr) — DHCP", "https://fr.wikipedia.org/wiki/DHCP"), ""), (2, doc("RFC 2131", "https://www.rfc-editor.org/rfc/rfc2131", "Protocol Summary"), ""),
        (3, doc("Wikipédia (fr) — BOOTP", "https://fr.wikipedia.org/wiki/BOOTP"), "")]


def test_each_number_leads_to_its_source_in_the_order_they_come():
    out = decide.cited([{"text": "Un bail [2]. Une adresse [1], [2]. Fin [2, 1]."}], DOCS, "fr")
    assert out[0]["text"] == "Un bail [1]. Une adresse [2][1]. Fin [1][2]."
    assert out[1]["text"].split("\n") == ["Sources :", "[1] RFC 2131, Protocol Summary — https://www.rfc-editor.org/rfc/rfc2131", "[2] Wikipédia (fr) — DHCP — https://fr.wikipedia.org/wiki/DHCP"]


def test_a_number_no_document_has_is_taken_out():
    assert decide.cited([{"text": "Vrai [1]. Inventé [7]. Fin."}], DOCS, "fr")[0]["text"] == "Vrai [1]. Inventé. Fin."
    assert decide.cited([{"text": "Sans document [1]."}], (), "fr") == [{"text": "Sans document."}]


@pytest.mark.parametrize("text", ["Lance `echo ${a[1]}` puis lis.", "```bash\necho [1]\n```", "Le tableau t[1] et [un lien](https://x.org).", "[1](https://x.org)"])
def test_brackets_that_are_no_citation_stay(text):
    assert decide.cited([{"text": text}], DOCS, "fr") == [{"text": text}]


def test_numbers_follow_the_sheet_of_the_official_sources():
    listed = "Sources officielles consultées :\n[1] CERT-FR — aucun avis\n[2] CISA KEV — 1 faille"
    docs = [(1, doc("Sources officielles", "", kind="official"), "")] + [(n + 1, d, t) for n, d, t in DOCS]
    out = decide.cited([{"text": "Une faille [1]. Un bail [3]."}], docs, "fr", listed)
    assert out[0]["text"] == "Une faille. Un bail [3]." and out[1]["text"].split("\n")[1].startswith("[3] RFC 2131")


def test_what_vint_computed_is_no_source():
    listed = "Sources officielles consultées :\n[1] RFC 1035 — noms de domaine"
    docs = [(1, doc("Calculé par Vint", "", kind="computed"), ""), (2, doc("Sources officielles", "", kind="official"), "")]
    assert decide.cited([{"text": "MTU du lien : 1400 [1]."}], docs, "fr", listed) == [{"text": "MTU du lien : 1400."}]


def test_a_contradicted_answer_does_not_replace_a_sourced_one(scripted):
    asked, script = scripted
    wrong = result("unconfirmed", "SSH utilise le port 80.")
    wrong.tries, wrong.kept = [types.SimpleNamespace(report=types.SimpleNamespace(hard=[]), check=types.SimpleNamespace(counts={"contradicted": 1}))], 0
    script.update(pulse=result("sourced", "SSH utilise le port 22.", u=NET), astral=wrong)
    choice, res, history = ask()
    assert res.segs[0]["text"] == "SSH utilise le port 22." and res.relayed["kept"] == "pulse" and history[-1] == {"assistant": res.segs}


def test_the_research_counts_in_the_time_of_the_answer(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(run_family.time, "perf_counter", lambda: now[0])
    given = []

    def research(*a, **k):
        now[0] += 4
    monkeypatch.setattr(run_family, "research_for", research)
    monkeypatch.setattr(run_family.reasoning, "exercise", lambda *a, **k: None)
    monkeypatch.setattr(run_family.reasoning, "respond", lambda *a, **k: given.append(k["max_time"]) or result("ok"))
    run_family.answer_once(None, Tools("fr"), [], "Comment fonctionne le DHCP ?", "pulse", max_time=15)
    assert given == [11.0]


@pytest.mark.parametrize("question, says", [("t'es qui ?", True), ("T’es quoi en fait ?", True), ("quel modèle tu utilises ?", True), ("tu es basé sur chatgpt ?", True), ("What model are you?", True),
                                            ("es-tu un robot ?", True), ("merci beaucoup !", False), ("salut vint !", False)])
def test_asked_who_it_is_vint_says_that_another_model_writes_some_answers(scripted, question, says):
    asked, script = scripted
    script["pulse"] = result("chat", "Je suis Vint.")
    texts = [s["text"] for s in run_family.answer_question(None, Tools("fr"), [], question)[2].segs]
    assert len(asked) == 1 and texts[0] == "Je suis Vint." and (len(texts) == 2 and "Qwen3.5-9B" in texts[1] if says else len(texts) == 1)
    script["installed"] = False  # nobody else writes: nothing to say
    script["pulse"] = result("chat", "Je suis Vint.")
    assert len(run_family.answer_question(None, Tools("fr"), [], question)[2].segs) == 1


def test_who_are_you_is_small_talk():
    from vint.reasoning import is_chat
    assert all(is_chat(q) for q in ("t'es qui ?", "quel modèle tu utilises ?", "es-tu une IA ?", "are you ChatGPT?")) and not is_chat("quel modèle OSI tu connais ?")


@pytest.mark.parametrize("unread, guards, answer, kept", [(["stolen"], [], "No. Revoke the stolen key first.", "astral"), (["relayer"], [], "No, it is not advised.", "pulse"),
                                                          (["copied"], ["key"], "No. Revoke the copied key first.", "astral")])
def test_a_yes_that_passed_over_a_trouble_does_not_win(scripted, unread, guards, answer, kept):
    asked, script = scripted
    text = "**Yes**: with key logins, SSH may stay reachable."
    script.update(pulse=result("judged", text, problem=types.SimpleNamespace(reader="host", data={"unread": unread, "verdict": True, "guards": guards}, text=text, diagnosis=None), u=NET), astral=result("ok", answer))
    assert ask()[1].relayed["kept"] == kept
