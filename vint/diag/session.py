"""The memory of a troubleshooting conversation, kept apart from the model's context window.

A Session holds what the conversation established, turn after turn: the symptoms, the system, the
machine's settings (and each change of them), the results of the commands the user ran, the
hypotheses and their levels, the causes confirmed and ruled out, the fixes proposed and applied, the
problems solved, the questions asked. It is stored with each answer (a {"diagnosis": ...} segment of
the assistant's turn, vint/cli.py segments()) and read back at the next turn, so a long conversation
or a shortened history loses nothing; when the segment is missing, the user's messages are read again
(vint/diag/converse.py from_history()).

Every field is plain data (JSON): no text of the model, nothing guessed. A value comes from the user's
words or from an output they pasted, with the turn it came from.
"""
import copy
from dataclasses import asdict, dataclass, field

STATES = {  # the state of the troubleshooting, said at the top of each answer
    "insufficient": ("Informations insuffisantes", "Not enough information"),
    "running": ("Diagnostic en cours", "Diagnosis in progress"),
    "probable": ("Cause probable", "Probable cause"),
    "confirmed": ("Cause très probable", "Very likely cause"),  # a setting shown wrong; its link to the symptom is inferred
    "fix": ("Correction proposée", "Fix proposed"),
    "verifying": ("Vérification en cours", "Checking the fix"),
    "resolved": ("Problème résolu", "Problem solved"),
}
SETTINGS = ("host", "prefix", "mask", "gateway", "dns")


@dataclass
class Session:
    lang: str = "fr"
    turn: int = 0  # the user's messages taken so far
    topic: str = None  # internet, server, vpn, web, slow, settings (vint/diag/topics.py)
    system: str = None  # vint/diag/systems.py: only when said or shown
    symptoms: dict = field(default_factory=dict)  # code -> {"turn", "words"}; "fixed" when it went away
    settings: dict = field(default_factory=dict)  # host, prefix, mask, gateway, dns (list): the current values
    version: int = 0  # +1 at each change of the settings: older results are about another configuration
    results: list = field(default_factory=list)  # each test run: {turn, version, test, target, ok, unreachable, no_arp, by}
    routes: list = field(default_factory=list)  # the last routing table shown
    routes_known: bool = False
    routes_table: bool = False  # the routes come from a pasted table (so "no default route" is read, not guessed)
    facts: dict = field(default_factory=dict)  # answers that are not settings: scope, link, vpn, error, port...
    hypotheses: dict = field(default_factory=dict)  # code -> level, at the last turn
    confirmed: list = field(default_factory=list)  # causes found certain
    excluded: dict = field(default_factory=dict)  # code -> {"why", "version"}
    reopened: list = field(default_factory=list)  # ruled out before, open again since the settings changed
    changes: list = field(default_factory=list)  # {turn, what, before, after, said}: "said" when the user says they changed it
    fixes: list = field(default_factory=list)  # {turn, code}: the fixes proposed
    applied: list = field(default_factory=list)  # {turn, code}: the fixes the user says they applied
    resolved: list = field(default_factory=list)  # {turn, codes, topic}: confirmed by the user, never assumed
    titles: dict = field(default_factory=dict)  # code -> the cause's words, to name it once it is gone
    failing: list = field(default_factory=list)  # the turns at which the user said it still fails
    tried: dict = field(default_factory=dict)  # code -> turn: a fix applied that changed nothing; that cause is ruled out
    asked: dict = field(default_factory=dict)  # question key -> the turns it was asked at
    pending: list = field(default_factory=list)  # the questions of the last answer
    asked_before: list = field(default_factory=list)  # the questions of the answer before (for "je ne sais pas")
    contradictions: list = field(default_factory=list)  # {turn, text}
    status: str = "insufficient"
    cause: str = None  # the primary cause at the last turn

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        keep = {k: copy.deepcopy(v) for k, v in (d or {}).items() if k in cls.__dataclass_fields__}  # never change the stored history
        return cls(**keep)

    def current_results(self):
        """The results about the current configuration: a ping of the old gateway says nothing of the new one."""
        return [r for r in self.results if r.get("version", 0) == self.version]

    def known(self, key):
        """Whether the conversation already gives what a question asks."""
        if key == "settings":
            return bool(self.settings.get("host"))
        if key == "system":
            return self.system is not None
        return key in self.facts

    def label(self):
        fr, en = STATES[self.status]
        return fr if self.lang == "fr" else en
