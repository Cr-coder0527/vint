"""Runs an open model for Vint: vint/neural/worker.py in its own process, started when a question needs it and
stopped after a while without one, which gives its memory back to the Mac.

Nothing here falls back on another model. A model that cannot run raises EngineError, whose text says why."""
import json
import os
import queue
import re
import subprocess
import threading
import time

from vint import watch
from vint.neural import registry

IDLE = float(os.environ.get("VINT_ENGINE_IDLE") or 600)  # seconds without a question before the memory is given back
GRACE = 3  # seconds the worker has to end by itself, with its measures, once the time is spent
LATE = {"finish": "time", "tokens": 0, "think_tokens": 0}
LOAD, STUCK = 240, 90  # seconds: to load; without a single message while it answers
ROOM = 0.75  # share of the model's memory that must be free: macOS compresses what other programs do not use for the rest
WANTED = os.environ.get("VINT_ENGINE_WANTED") or ""  # a file touched when a question lacks memory: a bench that watches it stops
YIELD = 20  # seconds left to that bench to give its memory back
WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py")

TEXT = {
    "weights": ("les fichiers du modèle sont introuvables dans {path}", "the model's files are not in {path}"),
    "python": ("l'environnement mlx-lm est introuvable ({path})", "the mlx-lm environment is not there ({path})"),
    "memory": ("il faut environ {need} Go de mémoire libre et il en reste {free} Go. Ferme des applications, ou choisis Nova",
               "it needs about {need} GB of free memory and {free} GB are left. Close some applications, or choose Nova"),
    "load": ("le chargement a échoué : {detail}", "loading failed: {detail}"),
    "died": ("le programme du modèle s'est arrêté pendant la réponse", "the model's process stopped while answering"),
    "stuck": ("le modèle ne répond plus ; il a été arrêté", "the model stopped responding; it was shut down"),
    "failed": ("la génération a échoué : {detail}", "the generation failed: {detail}"),
}


class EngineError(RuntimeError):
    """The model a profile names cannot answer. `say(lang)` is the sentence for the user."""

    def __init__(self, engine, code, **values):
        self.engine, self.code, self.values = engine, code, values
        super().__init__(self.say("en"))

    def say(self, lang="fr"):
        fr = lang == "fr"
        shown = {k: f"{v / 1e9:.1f}".replace(".", "," if fr else ".") if isinstance(v, (int, float)) else v for k, v in self.values.items()}
        why = TEXT[self.code][0 if fr else 1].format(**shown)
        return (f"{self.engine.title} n'est pas disponible : {why}. Aucun autre modèle n'a répondu à sa place."
                if fr else f"{self.engine.title} is not available: {why}. No other model answered in its place.")


def free_memory():
    """Bytes macOS can give without pushing other programs to disk (free, inactive, speculative and purgeable pages); None elsewhere."""
    try:
        out = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    page = re.search(r"page size of (\d+)", out)
    pages = [int(m) for m in re.findall(r"Pages (?:free|inactive|speculative|purgeable):\s+(\d+)", out)]
    return int(page.group(1)) * sum(pages) if page and pages else None


def _left(until):
    """Seconds left before `until`, for a lock: -1, without limit, when there is none."""
    return -1 if until is None else max(0.0, until - time.time())


class Client:
    """One model's process. generate() is for one thread at a time; the others wait for it."""

    def __init__(self, engine, command=None, idle=IDLE, load=LOAD, stuck=STUCK, memory=free_memory):
        self.engine, self.command, self.idle, self.load, self.stuck, self.memory = engine, command, idle, load, stuck, memory
        self.proc, self.messages, self.ready, self.n, self.since = None, None, None, 0, 0.0
        self.lock, self.timer = threading.RLock(), None

    @property
    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def check(self):
        """What is missing for the model to run here, before anything is loaded."""
        e = self.engine
        if self.command is None:
            if not e.path or not os.path.exists(os.path.join(e.path, "config.json")):
                raise EngineError(e, "weights", path=e.path)
            if not os.path.exists(registry.python()):
                raise EngineError(e, "python", path=registry.python())
        free = self.memory() if self.memory else None
        short = lambda: free is not None and e.memory and free < e.memory * ROOM  # noqa: E731
        if short() and WANTED:
            with open(WANTED, "a"):
                os.utime(WANTED)
            until = time.time() + YIELD
            while short() and time.time() < until:
                time.sleep(0.5)
                free = self.memory()
        if short():
            raise EngineError(e, "memory", need=e.memory * ROOM, free=free)

    def start(self, until=None, on_text=None):
        """What the worker said when it was ready. None when `until` passed first: the model goes on loading, for the
        next question."""
        with self.lock:
            if self.running:
                return self.ready or self._wait(until, on_text)
            if not _LOADING.acquire(timeout=_left(until)):
                return None
            try:
                return self._load(until, on_text)
            finally:
                _LOADING.release()

    def _load(self, until=None, on_text=None):
        """Loads the model, once any other open model has left the memory: two do not fit."""
        for other in list(_CLIENTS.values()):
            while other is not self and other.running:  # its answer ends first; looked at again, since its process may
                if until is not None and time.time() >= until:  # end by itself while its owner waits for _LOADING
                    return None
                if other.lock.acquire(timeout=0.2):
                    try:
                        other.stop(5 if until is None else min(5, _left(until)))
                    finally:
                        other.lock.release()
        if until is not None and time.time() >= until:
            return None
        self.check()
        watch.tell("waking")
        self.proc = subprocess.Popen(self.command or [registry.python(), "-u", WORKER, self.engine.path], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", bufsize=1)
        self.messages = queue.Queue()
        threading.Thread(target=self._read, args=(self.proc, self.messages), daemon=True).start()
        self.since = time.time()
        return self._wait(until, on_text)

    def _wait(self, until, on_text):
        m = {}
        while m == {} and time.time() < self.since + self.load:
            if until is not None and time.time() >= until:
                return None
            if on_text:
                on_text("")  # the page's Stop button
            m = self._next(min(1.0, self.since + self.load - time.time(), _left(until) if until is not None else 1.0))
        if not m or not m.get("ready"):
            self.stop()
            raise EngineError(self.engine, "load", detail=(m or {}).get("error") or "timeout")
        self.ready = m
        return m

    @staticmethod
    def _read(proc, messages):
        for line in proc.stdout:
            try:
                messages.put(json.loads(line))
            except ValueError:
                continue
        messages.put(None)  # the process is gone

    def _next(self, seconds):
        try:
            return self.messages.get(timeout=max(0.01, seconds))
        except queue.Empty:
            return {}

    def _send(self, **m):
        try:
            self.proc.stdin.write(json.dumps(m, ensure_ascii=False) + "\n")
            self.proc.stdin.flush()
        except (OSError, ValueError):
            self.stop()
            raise EngineError(self.engine, "died") from None

    def generate(self, messages, on_text=None, **options):
        """One generation; returns (text, numbers). An exception of on_text (the page's Stop button) cancels it.
        `max_seconds` counts from the call: waiting for the model and loading it included."""
        until = time.time() + options["max_seconds"] if options.get("max_seconds") is not None else None
        if on_text:
            on_text("")  # already stopped: nothing is loaded for it
        if not self.lock.acquire(timeout=_left(until)):
            return "", dict(LATE)
        try:
            self._rest(None)
            try:
                ready = self.start(until, on_text)
            except EngineError:
                raise
            except BaseException:  # stopped while the model was loading
                self._rest(self.idle)
                raise
            if until is not None:
                options["max_seconds"] = until - time.time()
                if ready is None or options["max_seconds"] <= 0:
                    self._rest(self.idle)
                    return "", dict(LATE)
            self.n += 1
            text, last = [], time.time()
            self._send(op="generate", id=self.n, messages=messages, **options)
            try:
                while True:
                    if until is not None and time.time() > until + GRACE:  # the worker is late to stop by itself
                        self._send(op="cancel", id=self.n)
                        return "".join(text), {**LATE, "tokens": len(text)}
                    m = self._next(1.0)
                    if m is None:
                        self.stop()
                        raise EngineError(self.engine, "died")
                    if not m:
                        if time.time() - last > self.stuck:
                            self.stop()
                            raise EngineError(self.engine, "stuck")
                        if on_text:
                            on_text("")  # lets the page cancel while the prompt is being read
                        continue
                    if m.get("id") != self.n:
                        continue  # the end of an answer cancelled earlier
                    last = time.time()
                    if "error" in m:
                        raise EngineError(self.engine, "failed", detail=m["error"])
                    if m.get("done"):
                        return "".join(text), m
                    text.append(m["text"])
                    if on_text:
                        on_text(m["text"])
            except EngineError:
                raise
            except BaseException:
                if self.running:
                    self._send(op="cancel", id=self.n)
                raise
            finally:
                self._rest(self.idle)
        finally:
            self.lock.release()

    def _rest(self, seconds):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        if seconds and self.running:
            self.timer = threading.Timer(seconds, self._idle)
            self.timer.daemon = True
            self.timer.start()

    def _idle(self):
        if self.lock.acquire(blocking=False):  # a question came meanwhile: not idle
            try:
                self.stop()
            finally:
                self.lock.release()

    def stop(self, grace=5):
        """Ends the process; its memory goes back to the system. `grace`: seconds it has to end by itself."""
        p, self.proc, self.ready = self.proc, None, None
        if self.timer:
            self.timer.cancel()
            self.timer = None
        if p is None:
            return
        try:
            p.stdin.close()
            p.wait(timeout=grace)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            p.kill()
            p.wait()
        p.stdout.close()


_CLIENTS, _LOADING = {}, threading.Lock()


def client(engine):
    """The one client of an engine in this program. The model is loaded by its first answer, and only one stays loaded."""
    if engine.id not in _CLIENTS:
        _CLIENTS[engine.id] = Client(engine)
    return _CLIENTS[engine.id]


def stop_all():
    for c in _CLIENTS.values():
        c.stop()


import atexit  # noqa: E402

atexit.register(stop_all)
