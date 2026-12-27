"""The process that runs an open model (vint/neural): started when needed, stopped when idle, never replaced."""
import os
import sys
import threading
import time

import pytest

from vint.neural import client, registry
from vint.neural.client import Client, EngineError

FAKE = os.path.join(os.path.dirname(__file__), "fake_engine.py")
ENGINE = registry.get("qwen3.5-9b")


def make(mode="ok", **kw):
    kw.setdefault("memory", None)
    kw.setdefault("idle", 30)
    return Client(ENGINE, command=[sys.executable, "-u", FAKE, mode], **kw)


def ask(c, text, **kw):
    return c.generate([{"role": "user", "content": text}], **kw)


def test_it_starts_at_the_first_question_only():
    c = make()
    assert not c.running
    text, numbers = ask(c, "hello", seed=7)
    assert text == "w0 w1 w2 " and numbers["finish"] == "stop" and numbers["seed"] == 7
    assert c.running
    c.stop()
    assert not c.running


def test_it_gives_its_memory_back_when_idle_and_starts_again():
    c = make(idle=0.2)
    ask(c, "hello")
    end = time.time() + 5
    while c.running and time.time() < end:
        time.sleep(0.05)
    assert not c.running
    assert ask(c, "hello")[0] == "w0 w1 w2 "
    c.stop()


def test_not_enough_memory_is_said_and_nothing_is_started():
    c = make(memory=lambda: 2e9)
    with pytest.raises(EngineError) as e:
        ask(c, "hello")
    assert e.value.code == "memory" and not c.running
    assert "Aucun autre modèle n'a répondu à sa place" in e.value.say("fr")
    assert "No other model answered" in e.value.say("en")


def test_missing_files_are_said(monkeypatch, tmp_path):
    monkeypatch.setenv("VINT_ENGINES", str(tmp_path))
    with pytest.raises(EngineError) as e:
        Client(ENGINE, memory=None).start()
    assert e.value.code == "weights"


def test_a_load_that_fails_or_never_ends():
    with pytest.raises(EngineError) as e:
        make("broken").start()
    assert e.value.code == "load" and "bad file" in e.value.say("en")
    c = make("silent", load=0.3)
    with pytest.raises(EngineError):
        c.start()
    assert not c.running


def test_stop_button_cancels_and_the_next_answer_is_clean():
    c, got = make(), []

    class Stop(Exception):
        pass

    def on_text(t):
        got.append(t)
        if len(got) > 3:
            raise Stop()

    with pytest.raises(Stop):
        ask(c, "long", on_text=on_text)
    assert ask(c, "hello")[0] == "w0 w1 w2 "  # nothing of the cancelled answer
    c.stop()


def test_a_crash_or_a_hang_is_said_and_the_next_question_works():
    c = make(stuck=1.5)
    for word, code in (("crash", "died"), ("hang", "stuck"), ("fail", "failed")):
        with pytest.raises(EngineError) as e:
            ask(c, word)
        assert e.value.code == code
        assert ask(c, "hello")[0] == "w0 w1 w2 "
    c.stop()


def test_two_open_models_are_never_loaded_together(monkeypatch):
    a, b = make(), make()
    b.engine = registry.get("qwen3.5-4b")
    monkeypatch.setattr(client, "_CLIENTS", {"qwen3.5-9b": a, "qwen3.5-4b": b})
    ask(a, "hello")
    assert client.client(b.engine) is b and a.running  # asking for the client loads nothing
    ask(b, "hello")
    assert b.running and not a.running
    ask(a, "hello")  # back to the first one, through the client already held
    assert a.running and not b.running
    a.stop()


def test_the_time_limit_counts_from_the_question_and_a_stopped_one_loads_nothing():
    c = make()
    assert ask(c, "hello", max_seconds=0)[1]["finish"] == "time"
    t = time.time()
    text, num = ask(c, "hang", max_seconds=0.2)  # a worker that does not stop by itself
    assert num["finish"] == "time" and time.time() - t < client.GRACE + 3
    c.stop()

    class Gone(Exception):
        pass

    def gone(_):
        raise Gone()

    c = make()
    with pytest.raises(Gone):
        ask(c, "hello", on_text=gone)
    assert not c.running


def test_a_line_written_over_and_over_is_seen():
    from vint.neural.worker import looping
    assert looping("a\n" + "LINK a - b | words\n" * 4) and not looping("LINK a - b | words\n" * 3)
    assert not looping("}\n" * 9) and not looping("\n" * 9) and not looping("one line here\ntwo lines here\n" * 4)


def test_every_open_model_says_its_license_and_origin():
    for e in registry.engines().values():
        card = e.card()
        assert card["license"] and card["origin"] and card["parameters"] and card["quantization"]
        if not e.own:
            assert e.conversion and e.sha256 and "revision" in e.conversion


def test_a_bench_that_holds_the_memory_is_asked_to_give_it_back(monkeypatch, tmp_path):
    wanted, seen = tmp_path / "wanted", []

    def memory():  # freed once the file is touched
        seen.append(wanted.exists())
        return 9e9 if len(seen) > 2 and wanted.exists() else 2e9
    monkeypatch.setattr(client, "WANTED", str(wanted))
    c = make(memory=memory)
    try:
        c.start()
        assert c.running and seen[0] is False and wanted.exists()
    finally:
        c.stop()
    monkeypatch.setattr(client, "YIELD", 0.6)  # nobody gives any: said, as before
    c = make(memory=lambda: 2e9)
    with pytest.raises(EngineError) as e:
        c.start()
    assert e.value.code == "memory" and not c.running


def test_the_time_limit_holds_while_the_model_loads_and_the_next_question_gets_it():
    c = make("slow")
    t = time.time()
    text, numbers = ask(c, "hello", max_seconds=0.3)
    assert text == "" and numbers["finish"] == client.LATE["finish"] and time.time() - t < 1.0
    assert c.running  # it goes on loading
    pid = c.proc.pid
    assert ask(c, "hello", max_seconds=5)[0] == "w0 w1 w2 " and c.proc.pid == pid
    c.stop()


def test_stop_is_heard_while_the_model_loads():
    c, t = make("slow", idle=0.2), time.time()

    def stop(x):
        if time.time() - t > 0.2:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        ask(c, "hello", on_text=stop)
    end = time.time() + 5
    while c.running and time.time() < end:
        time.sleep(0.05)
    assert not c.running  # and its memory comes back


def test_two_models_never_wait_for_each_other(monkeypatch):
    """One holds the right to load and waits for the other to finish; the other's process ends, and it wants to load."""
    a, b = make(), make()
    monkeypatch.setattr(client, "_CLIENTS", {"a": a, "b": b})
    b.start()
    done = []
    with b.lock:
        t = threading.Thread(target=lambda: done.append(ask(a, "hello")[0]), daemon=True)
        t.start()
        time.sleep(0.4)  # a holds _LOADING and waits for b
        assert not done
        b.proc.kill()
        b.proc.wait()
        t.join(5)  # b still holds its lock
        assert done == ["w0 w1 w2 "]
    a.stop()
    b.stop()


def test_a_model_that_is_slow_to_leave_does_not_cost_more_than_the_limit(monkeypatch):
    a, b = make(), make()
    monkeypatch.setattr(client, "_CLIENTS", {"a": a, "b": b})
    b.start()
    with b.lock:
        out, t = [], time.time()
        th = threading.Thread(target=lambda: out.append(ask(a, "hello", max_seconds=0.5)), daemon=True)
        th.start()
        th.join(5)
    assert out and out[0][1]["finish"] == client.LATE["finish"] and time.time() - t < 1.5 and not a.running
    b.stop()
