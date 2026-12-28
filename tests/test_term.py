"""An answer in a terminal: what is marked shows, nothing is lost, and a pipe gets the text as it is."""
import io
import re

import pytest

from vint import term

TEXT = """**Let SSH (22/tcp) in from 192.0.2.10 only** (ufw):
```bash
sudo ufw allow from 192.0.2.10 to any port 22 proto tcp comment 'a long line that is copied as it is, never cut in two'
```
- If the last command still shows an `ALLOW … Anywhere` line for this port, that line wins: remove it with `sudo ufw status numbered`, then the number.
| Port | Service |
|---|---|
| 22 | `ssh` |
| 27017 | **MongoDB** |
_Source: computed._"""


def plain(text):
    return re.sub(r"\033\[\d+m", "", text)


def test_marks_become_looks():
    out = term.render(TEXT, 80)
    assert "**" not in out and "`" not in out and "|" not in out and "_Source" not in out
    assert f"{term.CYAN}sudo ufw status numbered" in out.replace("\n  ", " ") or "sudo ufw status numbered" in plain(out).replace("\n  ", " ")
    assert "  sudo ufw allow from 192.0.2.10 to any port 22 proto tcp comment 'a long line that is copied as it is, never cut in two'" in plain(out).split("\n")
    assert "22     ssh" in plain(out) and "27017  MongoDB" in plain(out)


@pytest.mark.parametrize("width", [40, 80, 200])
def test_lines_are_cut_between_words_and_keep_them_all(width):
    line = "- The **network, the firewall and the port** are fine: you reached `sshd`, and it accepted none of the keys you offered to it, whatever their type."
    out = plain(term.render(line, width))
    assert all(len(x) <= min(width, term.MAX) for x in out.split("\n"))
    assert out.replace("\n ", "").split() == plain(line).replace("**", "").replace("`", "").split()


def test_a_star_or_an_underscore_of_the_text_stays():
    assert plain(term.render("2 * 3 * 4 = 24, and `*` listens everywhere, sshd_config.d too", 90)) == "2 * 3 * 4 = 24, and * listens everywhere, sshd_config.d too"


def test_a_pipe_gets_the_text_as_it_is():
    assert term.shown(TEXT, io.StringIO()) == TEXT
