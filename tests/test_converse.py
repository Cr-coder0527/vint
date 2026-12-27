"""Troubleshooting over several messages (vint/diag/converse.py): memory, states, questions, resolution."""
from vint.cli import segments
from vint.diag import converse, topics
from vint.diag.session import Session
from vint.solve import solve


def talk(turns, lang="fr", memory=True):
    history, out = [], []
    for u in turns:
        r = solve(u, history, lang)
        out.append(r)
        segs = segments(r) if r is not None else [{"text": ""}]
        history += [{"user": u}, {"assistant": segs if memory else [{"text": r.text if r else ""}]}]
    return out


def state(r):
    return r.data.get("state") if r is not None else None


def asks(r):
    return [a["key"] for a in r.data.get("asks") or []]


def test_starts_without_any_address_and_asks_two_questions_at_most():
    for msg in ("Je n'ai plus Internet.", "Mon serveur est inaccessible.", "Mon VPN se déconnecte tout le temps.",
                "Mes sites ne chargent plus.", "Mon réseau est lent.", "My Internet connection doesn't work anymore."):
        r = talk([msg], "en" if msg.startswith("My") else "fr")[0]
        assert r is not None and r.reader == "conversation", msg
        assert 1 <= len(asks(r)) <= 2, msg
        assert r.text.startswith("**État :") or r.text.startswith("**State:")
        assert sum(1 for a in r.data["asks"] if a["kind"] == "yesno") <= 1


def test_never_solved_without_the_users_word():
    rs = talk(["Je n'ai plus Internet depuis ce matin.", "Non, aucun appareil, même mon téléphone.", "Le voyant Internet de la box est rouge.",
               "J'ai redémarré la box."])
    assert [state(r) for r in rs] == ["insufficient", "probable", "fix", "verifying"]
    assert "Je ne le considère pas réglé avant ta confirmation" in rs[-1].text
    rs = talk(["Je n'ai plus Internet depuis ce matin.", "Non, aucun appareil, même mon téléphone.", "Le voyant Internet de la box est rouge.",
               "J'ai redémarré la box.", "Ça marche maintenant, merci !"])
    assert state(rs[-1]) == "resolved" and "la box ou la connexion" in rs[-1].text


def test_the_answer_to_a_test_is_not_the_problem_gone():
    # "en câble c'est rapide" answers the cable test: it says nothing of the problem being solved
    rs = talk(["Mon réseau est lent.", "En Wi-Fi.\nEn câble c'est rapide, normal."])
    assert state(rs[-1]) != "resolved"
    assert rs[-1].data["levels"]["wifi"] == "certain"


def test_a_passing_ping_after_still_failing_is_no_proof():
    rs = talk(["Mon IP est 192.168.10.37/24, passerelle 192.168.1.1, DNS 192.168.10.1. Plus d'Internet.",
               "J'ai changé la passerelle en 192.168.10.1.", "Toujours pas d'Internet.",
               "Envoi d'une requête 'Ping'  1.1.1.1 avec 32 octets de données :\nRéponse de 1.1.1.1 : octets=32 temps=12 ms TTL=57"])
    assert state(rs[-1]) != "resolved"
    assert rs[-1].data["levels"].get("dns_server") == "probable"  # the traffic goes out, names do not: DNS


def test_memory_holds_settings_system_and_results_across_turns():
    rs = talk(["Bonjour, je suis sous Windows 11, je n'arrive plus à aller sur Internet.", "Les autres PC du bureau marchent.",
               "   Adresse IPv4. . . . . . . . . . . . . .: 192.168.10.37\n   Masque de sous-réseau. . . . . . . . . : 255.255.255.0\n"
               "   Passerelle par défaut. . . . . . . . . : 192.168.1.1\n   Serveurs DNS. . . . . . . . . . . . . : 192.168.10.1"])
    r = rs[-1]
    assert r.data["system"] == "windows" and r.data["read"]["host"] == "192.168.10.37"
    assert r.diagnosis["facts"]["scope"] == "one"
    assert "gateway_outside" in r.data["levels"]
    assert "ipconfig /all` (Windows), `ip addr`" not in r.text  # the system is known: its own commands only


def test_memory_read_again_when_not_stored():
    turns = ["Je n'ai plus Internet depuis ce matin.", "Non, aucun appareil, même mon téléphone.", "Le voyant Internet de la box est rouge."]
    stored, replayed = talk(turns)[-1], talk(turns, memory=False)[-1]
    assert state(stored) == state(replayed) == "fix"
    assert stored.data["cause"] == replayed.data["cause"] == "isp"


def test_contradiction_and_correction_are_said():
    rs = talk(["Ma connexion Internet ne fonctionne plus. Ma passerelle c'est 10.180.198.97, je crois.",
               "Oui, les autres appareils marchent.",
               "$ ip addr show eth0\n    inet 10.180.197.88/24 brd 10.180.197.255 scope global dynamic eth0\n$ ip route\ndefault via 10.180.196.254 dev eth0 proto dhcp metric 100"])
    assert rs[-1].data["contradictions"] and "10.180.198.97" in rs[-1].text
    rs = talk(["Mon IP est 192.168.1.20/24, passerelle 192.168.1.1, DNS 192.168.1.1. Plus d'Internet.", "En fait le masque c'est 255.255.0.0."])
    assert "tu corriges" in rs[-1].text and rs[-1].diagnosis["settings"]["prefix"] == 16
    assert "mask_mismatch" not in rs[-1].data["levels"]  # a correction, not a second mask


def test_a_change_makes_old_tests_stale_and_reopens():
    s = Session(lang="fr", topic="internet", settings={"host": "192.168.1.20", "prefix": 24, "gateway": "192.168.1.1"},
                results=[{"turn": 1, "version": 0, "test": "ping", "target": "1.1.1.1", "ok": False, "public": True}])
    assert s.current_results()
    s.version += 1
    assert not s.current_results()


def test_a_fix_that_was_not_enough_is_checked_again_not_ruled_out():
    rs = talk(["Mon VPN WireGuard se déconnecte sans arrêt.", "Oui, Internet continue de marcher.",
               "Il se coupe après un moment sans trafic.", "J'ai ajouté PersistentKeepalive = 25.", "Toujours pas, il se coupe encore."])
    assert state(rs[-2]) == "verifying"
    assert rs[-1].data["levels"]["keepalive"] != "excluded" and "n'a pas suffi" in rs[-1].text


def test_server_inside_open_outside_closed_is_the_edge():
    rs = talk(["Mon serveur 82.205.170.62 est inaccessible en SSH.", "ssh: connect to host 82.205.170.62 port 22: Connection timed out",
               "Depuis Internet, en 4G.", "Depuis le réseau local :\n$ nc -vz 192.168.1.42 22\nConnection to 192.168.1.42 port 22 [tcp/ssh] succeeded!"])
    assert rs[-1].data["levels"]["nat"] == "certain" and rs[-1].data["levels"]["filtered"] == "excluded"


def test_not_taken_logic_knowledge_and_hypotheticals():
    assert talk(["Si le serveur est arrêté, alors le site est inaccessible. Le site est inaccessible. Peut-on en conclure que le serveur est arrêté ?"])[0].reader != "conversation"
    assert topics.detect("pourquoi un vpn se deconnecte ?") is None
    rs = talk(["Je n'ai plus Internet.", "C'est quoi le NAT ?"])
    assert rs[-1] is None or rs[-1].reader != "conversation"


def test_language_kept_when_only_outputs_are_pasted():
    rs = talk(["Mon serveur est inaccessible en SSH.", "ssh: connect to host 10.0.0.5 port 22: Connection refused"])
    assert rs[-1].text.startswith("**État :")


def test_new_problem_after_resolution_keeps_what_was_solved():
    rs = talk(["Mon VPN WireGuard se déconnecte sans arrêt.", "Oui, Internet continue de marcher.", "Il se coupe après un moment sans trafic.",
               "J'ai ajouté PersistentKeepalive = 25.", "Ça tient maintenant.", "Par contre mes sites ne chargent plus."])
    assert state(rs[4]) == "resolved"
    assert rs[-1].reader == "conversation" and rs[-1].diagnosis["topic"] == "web"
    assert rs[-1].diagnosis["resolved"] and rs[-1].diagnosis["resolved"][0]["topic"] == "vpn"


def test_session_round_trip():
    s = Session(lang="en", topic="vpn", facts={"vpn": "wireguard"})
    assert Session.from_dict(s.to_dict()) == s
    assert converse.from_history([{"user": "hello"}, {"assistant": [{"text": "hi"}]}]) is None


def test_a_slow_wifi_is_a_machine_on_wifi():
    # "mon wifi est lent": asking "Wi-Fi or cable?" would be not having listened
    for msg, lang in (("pourquoi mon wifi est lent le soir ?", "fr"), ("Mon Wi-Fi rame.", "fr"), ("my wifi is slow", "en")):
        r = talk([msg], lang)[0]
        assert r.data["facts"].get("link") == "wifi" if "facts" in r.data else "link" not in asks(r), msg
        assert "link" not in asks(r), msg
    assert "link" in asks(talk(["Mon réseau est lent."])[0])
    assert topics.facts("le wifi n'est pas lent") == {} and topics.facts("le wifi marche, c'est le cable qui est lent") == {}
