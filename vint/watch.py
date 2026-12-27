"""What the program is doing, told to whoever listens: the character of the web chat and of the terminal.

    with watch.listen(fn): ...   fn(kind) is called each time the work changes, on this thread only
    watch.tell(kind)             called by the code that does the work, where it does it

Kinds: reading (the question is read), calculating (an exact engine), searching (the documents), waking (an open model
is being loaded), checking (what was written is compared with the sources), scanning (tcpcat runs), remembering.
What the model is doing (thinking, writing) comes from its own output (vint/web.py PhasePrinter). A kind is told only
from the place where the work happens: a face that acts what the program does not do would be a lie."""
import contextlib
import threading

KINDS = ("reading", "calculating", "searching", "waking", "checking", "scanning", "remembering")
_here = threading.local()


@contextlib.contextmanager
def listen(fn):
    before = getattr(_here, "fn", None), getattr(_here, "last", None)
    _here.fn, _here.last = fn, None
    try:
        yield
    finally:
        _here.fn, _here.last = before


def tell(kind):
    fn = getattr(_here, "fn", None)
    if fn is not None and kind != _here.last:
        _here.last = kind
        fn(kind)


def again():
    """Something else happened since (the model wrote): the same kind may be told again."""
    _here.last = None
