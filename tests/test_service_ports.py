"""The ports a service card gives (dictionary_fixes.json in every card format), the IANA
registry for a service tcpcat's dictionary does not know, and a risk level no card gives."""
from vint import verify
from vint.tools import Tools


def test_dns_card_gives_udp_in_both_formats():
    for fmt in (1, 2):
        card = Tools("en", fmt=fmt).service("dns")
        assert "53/tcp" in card and "53/udp" in card


def test_snmp_card_gives_the_trap_port():
    assert "162/udp" in Tools("fr", fmt=1).service("snmp")


def test_only_port_fields_are_fixed_in_format_1():
    # http's "cleartext" correction changes what the card says: it waits for a model trained on format 2
    assert "cleartext" not in Tools("en", fmt=1).service("http")
    assert "cleartext" in Tools("en", fmt=2).service("http")


def test_a_service_outside_the_dictionary_gets_its_iana_ports():
    t = Tools("en", fmt=1)
    out = t.service("gopher server")
    assert out.startswith('"gopher server" is not in tcpcat\'s dictionary')
    assert "IANA registry gopher: 70/tcp, 70/udp" in out
    assert "whois (nicname): 43/tcp, 43/udp" in t.service("le protocole whois")
    assert "registre IANA finger : 79/tcp, 79/udp" in Tools("fr", fmt=1).service("finger")


def test_the_machines_own_list_of_ports_changes_nothing(monkeypatch):
    # Debian and Ubuntu name port 43 "whois", IANA names it "nicname"
    monkeypatch.setattr(Tools, "_etc_services", lambda self: {(43, "tcp"): ["whois"], (79, "tcp"): ["finger"]})
    t = Tools("en", fmt=1)
    assert "whois (nicname): 43/tcp, 43/udp" in t.service("whois")
    assert "finger: 79/tcp, 79/udp" in t.service("finger")


def test_the_services_added_to_the_dictionary_have_their_card():
    t = Tools("en", fmt=1)
    for name, port in (("NTP", "123/udp"), ("syslog", "514/udp"), ("DHCP", "67/udp"), ("tftp", "69/udp"), ("jellyfin", "8096"), ("proxmox", "8006")):
        assert port in t.service(name), name
    first = [e for e in t.dict if 9090 in (e["Ports"] or [])]
    assert first[0]["ID"] == "prometheus"  # on a port two services use, tcpcat's own card comes first
    assert all(e["Source"].startswith("https://") for e in t.dict if "Source" in e)


def test_no_iana_line_without_a_single_known_name():
    t = Tools("en", fmt=1)
    assert t.service("foo bar") == '"foo bar" is not in tcpcat\'s dictionary'
    assert t.service("nonexistentsvc") == '"nonexistentsvc" is not in tcpcat\'s dictionary'


def test_a_risk_level_no_card_gives_is_a_hard_problem():
    tools = Tools("fr", fmt=1)
    q = "Quel port utilise gopher ?"
    segs = [{"call": "service(\"gopher\")", "result": tools.service("gopher")},
            {"text": "Gopher ne devrait jamais être joignable depuis Internet (risque élevé). Le port 70/tcp : gopher."}]
    assert ("risk_unbacked", "eleve") in verify.check(q, segs, tools).hard


def test_a_risk_level_the_card_gives_is_still_checked_against_it():
    tools = Tools("fr", fmt=1)
    q = "Quel port utilise SNMP ?"
    card = tools.service("snmp")
    ok = [{"call": "service(\"snmp\")", "result": card}, {"text": "SNMP écoute sur 161/udp : risque élevé s'il est exposé."}]
    r = verify.check(q, ok, tools)
    assert not [x for x in r.hard if x[0].startswith("risk")]
    assert ("risk_ok", "") in r.verified


def test_a_risk_level_a_source_gives_is_backed():
    tools = Tools("en", fmt=1)
    segs = [{"text": "The risk is high when the service is left open."}]
    r = verify.check("Is it risky?", segs, tools, sources_text="Security guide: the risk is high for open resolvers.")
    assert not [x for x in r.hard if x[0] == "risk_unbacked"]
