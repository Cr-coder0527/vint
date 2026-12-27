"""A number with its unit belongs to one thing in a source: the checker reads to which."""
from vint import claims

SOURCE = "Une adresse IPv6 contient 128 bits, contre 32 bits pour IPv4."


def test_the_number_of_another_thing_is_a_contradiction():
    assert claims._measure_of_other("Une adresse n'a que 32 bits.", SOURCE, "adresse IPv6")


def test_the_right_number_or_another_subject_is_left_alone():
    assert claims._measure_of_other("Une adresse IPv6 fait 128 bits.", SOURCE, "adresse IPv6") is None
    assert claims._measure_of_other("Une adresse IPv4 fait 32 bits.", SOURCE, "adresse IPv6") is None
    assert claims._measure_of_other("L'en-tête IPv4 fait 20 octets.", "L'en-tête IPv4 fait 20 octets sans options, "
                                    "60 au plus.", "IPv4") is None
    assert claims._measure_of_other("Une adresse MAC fait 48 bits.", "Une adresse MAC fait 48 bits, soit 6 octets.",
                                    "adresse MAC") is None


def test_a_try_that_declines_is_recognised():
    import re
    from vint import reasoning
    from vint.family import fold
    said = lambda t: bool(reasoning.GIVES_UP.search(re.sub(r"['’]", " ", fold(t))))
    assert said("Ce n'est pas mon domaine : je suis fait pour le réseau et la sécurité, et je risquerais d'inventer.")
    assert said("Je ne m'occupe que du réseau et de la sécurité : sur ce sujet, je ne serais pas fiable.")
    assert not said("Les différences essentielles : des adresses de 128 bits au lieu de 32.")
