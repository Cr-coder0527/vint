"""D3: evidence in the user's own words and in pasted command output."""
import pytest

from vint import informal
from vint.diag import converse, read, topics
from vint.diag.session import Session
from vint.solve import solve
from vint.solve.base import Q


def parse(text):
    return read.settings(Q(text))[0]


@pytest.mark.parametrize("text,expected", [
    ("Les postes peuvent aller sur Internet mais pas ouvrir le partage.", {"internet_ok"}),
    ("Impossible de joindre le serveur, je peux accéder à Internet.", {"internet_ok"}),
    ("I can't open the share but I can reach the internet.", {"internet_ok"}),
    ("Les PC ne peuvent plus aller sur Internet.", {"internet_ko"}),
    ("Je n'arrive pas à sortir du réseau.", {"internet_ko"}),
    ("I can ping my LAN but cannot access the Internet.", {"lan_ok", "internet_ko"}),
    ("I can reach the LAN but not the Internet.", {"lan_ok", "internet_ko"}),
    ("Internet fonctionne mais les noms ne se résolvent pas.", {"internet_ok", "names_ko"}),
    ("DNS works but the internet doesn't work.", {"names_ok", "internet_ko"}),
    ("Le DNS répond et Internet ne marche plus.", {"names_ok", "internet_ko"}),
    ("I can resolve names but websites won't load.", {"names_ok"}),
    ("No websites load.", {"names_ko"}),
    ("Internet est OK mais le DNS est KO.", {"internet_ok", "names_ko"}),
    ("Browsing works but not DNS.", {"internet_ok", "names_ko"}),
    ("Je ne peux plus pinguer les postes.", set()),
    ("Nous arrivons à sortir du réseau.", {"internet_ok"}),
    ("Je ne navigue plus.", {"internet_ko"}),
    ("I cannot resolve names but I can browse.", {"names_ko", "internet_ok"}),
    ("Internet marche pas, pourquoi ?", {"internet_ko"}),
])
def test_clause_polarity(text, expected):
    assert set(parse(text).symptoms) == expected


@pytest.mark.parametrize("lang,text", [
    ("fr", "Pourquoi je n'ai plus Internet ? Mon PC a l'adresse 192.168.1.20/24, passerelle 192.168.1.1, DNS 192.168.1.1."),
    ("en", "Why can't I reach the internet? My laptop has 192.168.0.12/24, gateway 192.168.0.1."),
])
def test_why_reports_the_problem_with_settings(lang, text):
    r = converse.turn(text, [], lang)
    assert r.diagnosis["status"] == "running"
    assert r.diagnosis["symptoms"]["internet_ko"]["words"]


@pytest.mark.parametrize("text", [
    "Comment expliquer que je n'ai plus Internet ?",
    "Que faire quand Internet ne fonctionne plus ?",
    "Pourquoi Internet ne marche-t-il plus ?",
    "How come I can't reach the internet?",
    "How do I fix it when I can't access the internet?",
    "What should I do when the internet is down?",
    "Why doesn't the internet work?",
    "Why is the internet down?",
])
def test_open_question_reports_an_outage(text):
    assert set(parse(text).symptoms) == {"internet_ko"}
    assert topics.detect(Q(text).fold) == "internet"


def test_why_reports_a_dns_failure():
    text = "Pourquoi le DNS ne fonctionne plus ?"
    assert set(parse(text).symptoms) == {"names_ko"}
    assert topics.detect(Q(text).fold) == "web"


@pytest.mark.parametrize("text", ["Pourquoi le port 22 est-il dangereux ?", "Why is the SSH port risky?"])
def test_unrelated_question_does_not_change_the_diagnosis(text):
    sess = Session(topic="internet", turn=1, pending=["scope"])
    assert converse.go_on(sess, Q(text)) is None
    assert sess.turn == 1 and not sess.facts


@pytest.mark.parametrize("text", ["Pourquoi je ne peux pas pinguer 8.8.8.8 ?", "Why can't I ping 8.8.8.8?"])
def test_open_question_keeps_the_whole_ping_target(text):
    s = parse(text)
    ping, = s.observations
    assert ping.target == "8.8.8.8" and not ping.ok and not s.hosts


@pytest.mark.parametrize("output", [
    "$ ping -c 2 store.lab\nPING store.lab (10.4.0.7) 56(84) bytes of data.\n"
    "64 bytes from 10.4.0.7: icmp_seq=1 ttl=61 time=2 ms",
    "$ ping -c 2 10.4.0.7\n64 bytes from 10.4.0.7: icmp_seq=1 ttl=61 time=2 ms",
    "$ nslookup store.lab 10.4.0.1\nServer: 10.4.0.1\nAddress: 10.4.0.1#53\nName: store.lab\nAddress: 10.4.0.7",
])
def test_output_addresses_stay_out_of_settings_on_second_read(output):
    question = "I can't reach store by its short name.\n" + output + "\nWhat is wrong?"
    for text in (question, informal.normalize(question)[0]):
        assert not parse(text).roles
        assert parse("IP 10.4.0.7/24\n" + text).hosts == [("10.4.0.7", 24)]
    r = solve(question, lang="en")
    assert r is None or "conflict" not in r.data.get("levels", {})


def test_asking_about_a_ping_is_neither_a_result_nor_a_setting():
    s = parse("Can I ping 10.1.0.5?")
    assert not s.observations and not s.hosts


@pytest.mark.parametrize("text", [
    "Accéder à Internet", "Est-ce que je peux aller sur Internet ?", "Internet ne fonctionne pas ?",
    "Est-ce que le DNS marche ?", "Le DNS fonctionne-t-il ?", "Y a-t-il une panne si Internet marche ?",
    "Does DNS work?", "Is the internet down?", "Do I have internet?", "Could I reach the internet?",
    "Est-ce que le DNS marche, ou Internet ne marche plus ?", "Does DNS work, or is my internet down?",
    "Peut-être que, finalement, Internet marche.", "Maybe, the internet is down.",
    "Pourquoi le message dit-il « Internet ne marche pas » ?", 'Why does it say "no internet"?',
    "If I can't reach the internet, check the router.", "Si le DNS ne répond pas, que faire ?",
    'The message says "no Internet".', "Il cite « je ne peux pas aller sur Internet ».",
    "Can I resolve names?", "What if the Internet is down?", "« Internet fonctionne »",
])
def test_not_reported(text):
    assert not parse(text).symptoms
    assert topics.detect(Q(text).fold) is None


@pytest.mark.parametrize("text", [
    "La passerelle ne répond pas au ping mais Internet marche.",
    "I can reach the internet but the gateway does not respond to ping.",
    "ping 1.1.1.1 works.",
])
def test_no_implicit_failure_on_adoption_or_reconstruction(text):
    r = converse.turn("IP 10.1.0.5/24, gateway 10.1.0.1. " + text + " Normal ?", [], "fr")
    assert r.data["hypotheses"]
    sess = Session.from_dict(r.diagnosis)
    assert "internet_ko" not in sess.symptoms
    for topic in ("internet", "web"):
        sess.topic = topic
        assert "internet_ko" not in converse._settings_object(sess).symptoms


def test_a_later_observation_supersedes_the_opposite():
    sess = Session(topic="internet", turn=1, symptoms={"internet_ko": {"turn": 1, "words": "no internet"}})
    q = Q("Internet works but names don't resolve.", "en")
    converse.merge(sess, read.settings(q)[0], q)
    assert set(converse._settings_object(sess).symptoms) == {"internet_ok", "names_ko"}
    q = Q("Now I cannot access the internet.", "en")
    converse.merge(sess, read.settings(q)[0], q)
    assert "internet_ok" not in converse._settings_object(sess).symptoms
    assert "internet_ko" in converse._settings_object(sess).symptoms


def dialog(*messages):
    history = []
    for msg in messages:
        r = converse.turn(msg, history, "fr")
        assert r is not None, msg
        history.extend([{"user": msg}, {"assistant": [{"diagnosis": r.diagnosis}]}])
    return r


VPN = ("Mon VPN WireGuard se déconnecte sans arrêt.", "Oui, Internet continue de marcher.",
       "Il se coupe après un moment sans trafic.")


@pytest.mark.parametrize("reply", ["Si, ça marche.", "Yes, it works."])
def test_affirmative_reply_after_fix(reply):
    r = dialog(*VPN, "C'est fait.", reply)
    assert r.diagnosis["status"] == "resolved"


@pytest.mark.parametrize("reply,code,topic", [
    ("I put the route back.", "no_default_route", "internet"),
    ("I've opened TCP port 443.", "filtered", "server"),
    ("I aligned the timers.", "rekey", "vpn"),
    ("I switched to Ethernet.", "underlay", "vpn"),
    ("Je suis passée en 5 GHz.", "wifi", "slow"),
])
def test_action_in_reply_to_proposed_fix_needs_verification(reply, code, topic):
    sess = Session(topic=topic, turn=1, pending=["apply"], fixes=[{"turn": 1, "code": code}])
    r = converse.go_on(sess, Q(reply))
    assert r.data["state"] == "verifying"
    assert r.diagnosis["applied"][-1]["codes"] == [code]
    assert r.diagnosis["pending"] == ["verify"]


@pytest.mark.parametrize("reply", [
    "I think I opened the port.", "I didn't switch to Ethernet.", "Je suis passé en câble ?",
    "If I switched to Ethernet, would that help?", "Thanks.", "How do I open the port?",
])
def test_short_reply_is_not_by_itself_a_fix(reply):
    sess = Session(topic="server", turn=1, pending=["apply"])
    converse.go_on(sess, Q(reply))
    assert not sess.applied


@pytest.mark.parametrize("reply", [
    "ok fait", *[f"J'ai {verb} le réglage." for verb in ("ajusté", "rétabli", "validé")],
    *[f"I {verb} the setting." for verb in ("toggled", "saved", "updated")],
    " ".join(["ok"] * 40),
])
def test_unclassified_reply_to_a_fix_keeps_the_check_without_claiming_application(reply):
    proposed = dialog(*VPN).diagnosis
    assert proposed["pending"] == ["apply"]
    sess = Session.from_dict(proposed)
    r = converse.go_on(sess, Q(reply))
    assert r.data["state"] == "verifying" and sess.pending == ["verify"]
    assert "Correction appliquée" not in r.text
    for key in ("applied", "tried", "fixes", "version", "facts", "results"):
        assert r.diagnosis[key] == proposed[key]
    r = converse.go_on(sess, Q("Ça marche maintenant."))
    assert r.data["state"] == "resolved" and not sess.resolved[-1]["codes"]
    assert "n'avait rien changé" not in r.text


@pytest.mark.parametrize("reply", ["I think I did it.", "It works?", "« pas d'Internet »", "ping 1.1.1.1 works ?"])
def test_uncertain_verification_stays_in_the_conversation_without_new_evidence(reply):
    before = dialog(*VPN, "Done.").diagnosis
    r = converse.go_on(Session.from_dict(before), Q(reply))
    assert r.data["state"] == "verifying"
    for key in ("topic", "applied", "results", "symptoms", "failing", "version"):
        assert r.diagnosis[key] == before[key]


@pytest.mark.parametrize("reply", [" ".join(["ok"] * 41), "C'est quoi le NAT ?", "What if I restart the VPN?"])
def test_reply_window_does_not_override_a_change_of_subject(reply):
    sess = Session.from_dict(dialog(*VPN).diagnosis)
    before = sess.to_dict()
    assert converse.go_on(sess, Q(reply)) is None
    assert sess.to_dict() == before


def test_short_answers_and_failure_reports_take_priority_over_the_fallback():
    assert dialog("Je n'ai plus Internet.", "Non.").diagnosis["facts"]["scope"] == "all"
    assert dialog(*VPN, "c'est bon j'ai changé").data["state"] == "resolved"
    r = dialog(*VPN, "done", "still the same")
    assert r.diagnosis["failing"] == [5] and r.diagnosis["tried"] == {"keepalive": 5}


def test_failed_fix_does_not_block_a_different_confirmed_cause():
    steps = ("My websites won't load.", "ping 8.8.8.8 works.\nnslookup example.org\nno servers could be reached",
             "I changed my DNS.", "Still broken.",
             "ping 8.8.8.8 works.\nnslookup example.org\nName: example.org\nAddress: 10.2.3.4",
             "Another browser works. No pages load.")
    r = dialog(*steps)
    assert r.data["state"] == "fix" and r.data["fixes"] == ["browser"]
    r = dialog(*steps, "I disabled the proxy.")
    assert r.data["state"] == "verifying"
    assert [a["codes"] for a in r.diagnosis["applied"]] == [["dns"], ["browser"]]


@pytest.mark.parametrize("text", [
    "Si je redémarre la box, Internet ne marche toujours pas.",
    "Même si le DNS répond, Internet ne marche toujours pas.",
    "If I restart the router, the internet still doesn't work.",
    "Even if DNS works, the internet still doesn't work.",
])
def test_only_the_condition_is_hypothetical(text):
    assert set(parse(text).symptoms) == {"internet_ko"}
    r = dialog("Je n'ai plus Internet.", text)
    assert r.diagnosis["turn"] == 2 and not r.diagnosis["applied"]


def test_legacy_session_without_gateway_evidence():
    sess = Session.from_dict({"settings": {"host": "10.8.9.5", "prefix": 24, "gateway": "10.0.0.1"}, "facts": {}})
    assert converse._settings_object(sess).no_gateway_route is False


@pytest.mark.parametrize("steps", [
    ("J'ai ajouté le réglage.", "Toujours pas."),
    ("I applied it. Still broken.",),
    ("I did it but it didn't help.",),
    ("Il se coupait au repos. J'ai ajouté le réglage. Toujours pas.",),
    ("J'ai ajouté le réglage.", "Toujours pas.", "En Wi-Fi."),
])
def test_old_support_is_not_new_evidence(steps):
    r = dialog(*VPN, *steps)
    assert r.data["levels"]["keepalive"] == "possible"
    assert "keepalive" not in r.data["fixes"]


def test_new_evidence_can_support_a_failed_fix_again():
    r = dialog(*VPN, "C'est fait.", "Toujours pas.", "Il se coupe au repos.")
    assert r.data["levels"]["keepalive"] == "probable"
    r = dialog("Je n'ai plus Internet.", "Non, aucun appareil.", "Le voyant Internet est rouge.",
               "J'ai redémarré la box.", "Toujours pas.")
    assert r.data["levels"]["isp"] == "possible"


@pytest.mark.parametrize("reply", ["Je ne suis pas sûr d'avoir appliqué la correction. Toujours pas.",
                                   "I think I applied it. Still broken.", "I didn't apply it. No change."])
def test_uncertain_application_does_not_demote(reply):
    r = dialog(*VPN, reply)
    assert not r.diagnosis["applied"]
    assert r.data["levels"]["keepalive"] == "probable"


LOCAL = "10.8.9.0/24 dev enp1s0 proto kernel scope link src 10.8.9.5"


@pytest.mark.parametrize("table,state", [
    ("", "unknown"), (LOCAL, "partial"), ("IPv4 Route Table\nActive Routes:", "partial"),
    ("$ ip route show dev enp1s0\n" + LOCAL, "partial"),
    ("Extrait de ip route :\n" + LOCAL, "partial"),
    ("Internet:\n" + LOCAL, "partial"),
    ("$ ip route\n10.8.9.1 dev eth0 FAILED", "unknown"),
    ("$ ip route\n" + LOCAL + "\n...", "partial"),
    ("$ ip route\n" + LOCAL + "\n…\nping 8.8.8.8", "partial"),
    ("$ ip route\n" + LOCAL + "\n(extrait partiel)", "partial"),
    ("$ ip route\n" + LOCAL + "\n(partial excerpt)", "partial"),
    ("$ ip route\n" + LOCAL + "\ndefault nhid 3", "partial"),
    ("$ ip route\n" + LOCAL, "complete"),
    ("IPv4 Route Table\nActive Routes:\nNetwork Destination Netmask Gateway Interface Metric\n"
     "10.8.9.0 255.255.255.0 On-link 10.8.9.5 281", "complete"),
    ("Routing tables\nInternet:\nDestination Gateway Flags Netif\n10.8.9 link#4 UCS en0", "complete"),
])
def test_completeness(table, state):
    s = parse(table)
    assert s.routes_state == state
    assert not s.hosts


@pytest.mark.parametrize("following", [
    "\nVoici la suite.", "\nHere is the next check.", "PING 8.8.8.8 (8.8.8.8)",
    "traceroute example.org", "nslookup example.org", "dig example.org", "curl https://example.org",
])
def test_table_ends_before_next_output(following):
    assert parse("$ ip route\n" + LOCAL + "\n" + following).routes_state == "complete"


@pytest.mark.parametrize("lang,problem", [("fr", "Je n'ai plus internet."), ("en", "I have no internet.")])
def test_unprompted_ping_after_full_table(lang, problem):
    r = converse.turn(problem + "\n$ ip route\n192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.20"
                      "\nping 8.8.8.8 : connect: Network is unreachable", [], lang)
    assert r.diagnosis["routes_known"] and r.diagnosis["results"][0]["unreachable"]
    assert r.diagnosis["hypotheses"]["no_default_route"] == "certain"
    assert r.diagnosis["status"] == "fix"


@pytest.mark.parametrize("table,device", [
    ("Routing tables\nInternet:\nDestination Gateway Flags Netif\ndefault  link#17  UCSg  utun6", "utun6"),
    ("$ ip route\ndefault dev ppp0", "ppp0"),
    ("$ ip route\n0.0.0.0/0 dev tun0", "tun0"),
])
def test_interface_default_counts(table, device):
    r = dialog("Je n'ai plus Internet.\n" + table)
    assert r.diagnosis["routes_known"]
    assert any(d["dest"] == "default" and d["via"] is None and d["dev"] == device for d in r.diagnosis["routes"])
    assert "no_default_route" not in r.data["levels"]
    assert device in r.text and "aucune route par défaut" not in r.text


def test_partial_table_does_not_close_a_gateway_exception():
    r = dialog("IP 10.8.9.5/24, passerelle 10.0.0.1. Plus d'Internet.", LOCAL)
    assert r.data["levels"]["gateway_outside"] == "probable"
    assert "no_default_route" not in r.data["levels"]
    assert "aucune route par défaut" not in r.text
    assert not converse.known(Session.from_dict(r.diagnosis), "routes")


CONFIG = "Linux, IP 10.8.9.5/24, gateway 10.8.9.1. No Internet.\n"
UNREACHABLE = "$ ping 8.8.8.8\nping: connect: Network is unreachable\n"


@pytest.mark.parametrize("table,expected", [
    ("", "probable"), (LOCAL, "probable"),
    ("$ ip route\ndefault via 10.8.9.1 dev eth0\n" + LOCAL, "probable"),
    ("$ ip route\n" + LOCAL, "certain"),
])
def test_unreachable_is_destination_specific(table, expected):
    r = converse.turn(CONFIG + UNREACHABLE + table, [], "en")
    assert r.data["hypotheses"]["no_default_route"] == expected
    assert "Network is unreachable" in r.text and "8.8.8.8" in r.text
    assert "sudo ip route add default via 10.8.9.1" in r.text
    assert "**Careful**" in r.text


def test_ping_then_full_table_without_host_settings():
    first = dialog("Plus d'Internet.", UNREACHABLE)
    assert first.data["levels"]["no_default_route"] == "probable"
    assert "Network is unreachable" in first.text
    after = dialog("Plus d'Internet.", UNREACHABLE, "$ ip route\n" + LOCAL)
    assert after.data["levels"]["no_default_route"] == "certain"


@pytest.mark.parametrize("symptom", [
    "Internet fonctionne mais les sites ne chargent pas.",
    "Websites won't load.",
    "No internet.\n$ ping 1.1.1.1\n64 bytes from 1.1.1.1: ttl=56",
])
def test_known_absence_does_not_always_explain_the_complaint(symptom):
    r = dialog(symptom + "\n$ ip route\n" + LOCAL)
    assert r.diagnosis["routes_known"]
    assert r.data["levels"]["no_default_route"] == "probable"
    assert "no_default_route" not in r.data["confirmed"]
    assert "aucune route par défaut" in r.text and "reste à vérifier" in r.text


def test_working_internet_also_limits_a_ping_based_explanation():
    r = converse.turn(CONFIG.replace("No Internet", "Internet works") + UNREACHABLE + "$ ip route\n" + LOCAL, [], "en")
    assert r.data["hypotheses"]["no_default_route"] == "probable"
    assert "specific routes" in r.text.lower()


@pytest.mark.parametrize("text,ok", [
    ("I can ping the gateway but DNS fails.", True),
    ("Je peux pinguer la passerelle mais le DNS ne répond pas.", True),
    ("I cannot ping 10.1.1.1 and the internet works.", False),
])
def test_ping_and_other_predicates(text, ok):
    result, = parse(text).observations
    assert result.test == "ping" and result.ok is ok


@pytest.mark.parametrize("symptom,level", [
    ("No Internet.", "certain"),
    ("Internet marche mais les noms ne se résolvent pas.", "probable"),
])
def test_first_configuration_and_memory_agree_on_complete_table(symptom, level):
    r = dialog(CONFIG.replace("No Internet.", symptom) + "$ ip route\n" + LOCAL)
    assert r.data["hypotheses"]["no_default_route"] == r.diagnosis["hypotheses"]["no_default_route"] == level
    assert "aucune route par défaut" in r.text


def test_new_public_result_cancels_an_implicit_failure():
    sess = Session(topic="internet", turn=1, symptoms={"internet_ko": {"turn": 1, "words": ""}})
    q = Q("ping 8.8.8.8 works", "en")
    converse.merge(sess, read.settings(q)[0], q)
    assert not converse._settings_object(sess).symptoms


@pytest.mark.parametrize("reply,level", [
    ("Le voyant Internet est rouge. J'ai redémarré la box. Toujours pas.", "possible"),
    ("J'ai redémarré la box. Toujours pas. Le voyant Internet est rouge.", "certain"),
])
def test_measurement_order_in_application_message(reply, level):
    r = dialog("Je n'ai plus Internet.", "Non, aucun appareil.", "Le voyant Internet est rouge.", reply)
    assert r.data["levels"]["isp"] == level
