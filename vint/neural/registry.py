"""The neural models a profile can name (vint/models/engines.json), and where they are on this machine.

A model's files and the interpreter that has mlx-lm are looked for in $VINT_ENGINES, else in
~/.cache/vint/engines: <directory>/ for the weights, .venv-open/ for the environment ($VINT_MLX_PYTHON names
another interpreter). To change the model of a profile, change "engine" in its model.json; $VINT_ENGINE_ASTRAL
and $VINT_ENGINE_ZENITH do it for one run (the comparisons of training/)."""
import json
import os
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OWN = "vint-69m"


@dataclass
class Engine:
    id: str
    title: str
    kind: str  # vint: the model of vint/model.py, loaded by Vint; mlx-lm: a process of its own
    parameters: int
    quantization: str
    license: str
    origin: str
    directory: str = ""
    context: int = 1024
    memory: int = 0  # bytes at its highest, measured with a conversation
    conversion: str = ""
    note: str = ""
    sha256: dict = field(default_factory=dict)
    sampling: dict = field(default_factory=dict)

    @property
    def own(self):
        return self.kind == "vint"

    @property
    def path(self):
        return os.path.join(home(), self.directory) if self.directory else None

    def size(self, lang="fr"):
        n = self.parameters
        if n < 1e9:
            return f"{n / 1e6:.1f}".rstrip("0").rstrip(".").replace(".", "," if lang == "fr" else ".") + (" millions" if lang == "fr" else " million")
        return f"{n / 1e9:.2f}".replace(".", "," if lang == "fr" else ".") + (" milliards" if lang == "fr" else " billion")

    def card(self):
        """What the page shows and the license asks to say."""
        return {"id": self.id, "title": self.title, "parameters": self.parameters, "quantization": self.quantization,
                "license": self.license, "origin": self.origin, "conversion": self.conversion, "own": self.own}


def home():
    return os.environ.get("VINT_ENGINES") or os.path.join(os.path.expanduser("~"), ".cache", "vint", "engines")


def python():
    return os.environ.get("VINT_MLX_PYTHON") or os.path.join(home(), ".venv-open", "bin", "python")


def engines():
    with open(os.path.join(HERE, "models", "engines.json"), encoding="utf-8") as f:
        return {k: Engine(id=k, **v) for k, v in json.load(f).items()}


def get(eid):
    e = engines().get(eid or OWN)
    if e is None:
        raise ValueError(f"unknown engine {eid!r} (vint/models/engines.json has: {', '.join(engines())})")
    return e


def of(profile):
    """The engine a profile writes with. Only a profile that has an open model's levels can be given another one."""
    if isinstance(profile, str):
        raise TypeError(f"a profile, not its name: {profile}")  # its name alone would give the own model, silently
    other = os.environ.get(f"VINT_ENGINE_{profile.id.upper()}") if getattr(profile, "levels", None) else None
    return get(other or getattr(profile, "engine", None) or OWN)
