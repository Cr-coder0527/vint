"""Vint's character: what it shows comes from the program (vint/watch.py) and from the certainty, never from a script."""
import io
import json
import os
import shutil
import subprocess
import sys

import pytest

from vint import certainty, face, reasoning, watch
from vint.tools import Tools

HERE = os.path.dirname(os.path.abspath(__file__))
CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
JS = os.path.join(HERE, "..", "vint", "data", "character.js")
node = pytest.mark.skipif(not shutil.which("node"), reason="needs node")


def in_node(code):
    r = subprocess.run(["node", "-e", f"const C = require({json.dumps(os.path.abspath(JS))}); console.log(JSON.stringify((() => {{{code}}})()))"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_events_are_told_once_and_only_to_the_one_who_listens():
    heard = []
    watch.tell("reading")  # nobody listens
    with watch.listen(heard.append):
        for k in ("reading", "reading", "searching", "checking"):
            watch.tell(k)
        watch.again()
        watch.tell("checking")
    watch.tell("reading")
    assert heard == ["reading", "searching", "checking", "checking"]


def test_a_listener_does_not_hide_the_one_around_it():
    outer, inner = [], []
    with watch.listen(outer.append):
        watch.tell("reading")
        with watch.listen(inner.append):
            watch.tell("reading")
        watch.tell("searching")
    assert (outer, inner) == (["reading", "searching"], ["reading"])


def test_an_exercise_is_never_shown_as_a_search():
    from vint.run_family import answer_question
    heard = []
    with watch.listen(heard.append):
        _, _, res = answer_question(None, Tools("fr"), [], "combien d'hôtes dans un /26 ?")
    assert res.status == "calculated" and heard == ["calculating"]


@node
def test_the_page_and_the_terminal_show_the_same_pose():
    cases = [(s, lv, c) for s in ("calculated", "clarify", "verified", "ok") for lv in certainty.LEVELS for c in (False, True)]
    js = in_node(f"return {json.dumps(cases)}.map(([s, l, c]) => C.ofAnswer(s, l, c))")
    assert js == [face.pose(*x) for x in cases]


@node
def test_every_event_and_every_level_has_a_drawing():
    states = set(in_node("return C.STATES"))
    assert set(watch.KINDS) <= states and {"thinking", "writing"} <= states
    assert {face.pose("ok", lv) for lv in certainty.LEVELS} <= states
    assert set(face.WORDS) == set(watch.KINDS) | {"thinking", "writing"}


@node
def test_a_still_drawing_has_no_animation_and_says_its_name():
    svg = in_node("return C.svg({state: 'sure', still: true, title: 'a <b>'})")
    assert "a &lt;b" in svg and "<b>" not in svg and "<animate" not in svg


@node
def test_the_still_images_are_the_drawing_of_today(tmp_path):
    """assets/character comes from vint/data/character.js (node training/character_assets.mjs): never edited by hand."""
    from xml.dom import minidom
    root = os.path.join(HERE, "..")
    for d in ("training", "vint/data"):
        os.makedirs(tmp_path / d)
    shutil.copy(os.path.join(root, "training", "character_assets.mjs"), tmp_path / "training")
    data = os.path.dirname(os.path.abspath(JS))
    for f in os.listdir(data):
        if f == "character.js" or f.startswith("cat-"):
            shutil.copy(os.path.join(data, f), tmp_path / "vint" / "data")
    subprocess.run(["node", str(tmp_path / "training" / "character_assets.mjs")], check=True, timeout=60)
    made, kept = tmp_path / "assets" / "character", os.path.join(root, "assets", "character")
    assert sorted(os.listdir(made)) == sorted(os.listdir(kept))
    for f in os.listdir(made):
        text = (made / f).read_text(encoding="utf-8")
        minidom.parseString(text)
        with open(os.path.join(kept, f), encoding="utf-8") as k:
            assert k.read() == text, f


def test_every_picture_the_drawing_uses_is_shipped_and_served():
    import re
    from vint import web
    with open(JS, encoding="utf-8") as f:
        art = json.loads(re.search(r"/\* ART \*/(.*?)/\* END \*/", f.read(), re.S).group(1))
    assert set(art) == {"tail", "body", "ear-l", "ear-r", "head", "paw-l", "paw-r"}
    for name in art:
        for file in (f"cat-{name}.webp", f"cat-night-{name}.webp"):  # lit for the light page, and for the dark one
            path = os.path.join(os.path.dirname(web.CHARACTER), file)
            with open(path, "rb") as f:
                head = f.read(12)
            assert head[:4] == b"RIFF" and head[8:] == b"WEBP" and os.path.getsize(path) < 40_000
            assert web.CAT.fullmatch("/" + file)
    for bad in ("/cat-../../secrets.json", "/cat-x.webp", "/cat-head.webp/..", "/cat-head.webp\n"):
        assert not web.CAT.fullmatch(bad)


@pytest.mark.parametrize("level,dots", [("very_likely", "●●●"), ("likely", "●●○"), ("possible", "●○○"), ("insufficient", "○○○"), ("confirmed", "◠◠◠")])
def test_the_dots_say_how_sure(level, dots):
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    assert face.answered("ok", {"level": level, "label": "L", "why": "w"}, stream=out) == f"^{dots}^ L: w"


def test_plain_letters_without_utf8_and_nothing_when_it_is_no_terminal():
    out = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    line = face.answered("ok", {"level": "likely", "label": "Likely", "why": ""}, stream=out)
    assert line == "(**o) Likely"
    with face.Live("fr", stream=out).shown() as live:
        watch.tell("searching")
    out.flush()
    assert not live.on and out.buffer.getvalue() == b""
    for state in {**face.DOTS, **face.MOVES}:
        for dots in face.MOVES.get(state, (None,)):
            face.head(state, dots, colour=False, utf8=False).encode("ascii")


def test_the_line_of_a_terminal_follows_the_work_and_leaves_nothing_behind():
    class Tty(io.StringIO):
        encoding = "utf-8"

        def isatty(self):
            return True
    import time
    out = Tty()
    with face.Live("fr", stream=out).shown() as live:
        watch.tell("searching")
        time.sleep(0.3)
        live.follow({"t": "phase", "kind": "text"})
        time.sleep(0.3)
    text = out.getvalue()
    assert "Je cherche dans mes documents." in text and "J'écris." in text and text.endswith("\r\033[2K")


def test_careful_is_told_with_the_answer():
    from vint.run_family import answer_question, careful_of
    ask = lambda q: answer_question(None, Tools("fr"), [], q)[2]  # noqa: E731
    assert careful_of(ask("je veux tout bloquer sauf https avec ufw, donne les commandes"))
    assert not careful_of(ask("je veux tout bloquer sauf https et ssh avec ufw, donne les commandes"))
    assert reasoning is not None


@pytest.mark.skipif(not (shutil.which("node") and os.path.exists(CHROME)), reason="needs node and Chrome")
def test_the_character_in_a_browser():
    """tests/character_page.mjs: the poses follow the answers, the setting hides it, reduced motion stops it."""
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "page_server.py")], stdout=subprocess.PIPE, text=True)
    try:
        url = server.stdout.readline().strip()
        r = subprocess.run(["node", os.path.join(HERE, "character_page.mjs"), url], capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
    finally:
        server.terminate()
        server.wait()
