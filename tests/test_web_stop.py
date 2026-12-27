"""The page's Stop button: a page that leaves is noticed even while the model writes nothing."""
import http.client
import json
import queue
import threading
import time
from http.server import ThreadingHTTPServer

from vint import web


class Silent(threading.Thread):
    """Answers nothing until it is told the page has left."""

    def __init__(self):
        super().__init__(daemon=True)
        self.jobs, self.ready, self.left = queue.Queue(), threading.Event(), queue.Queue()
        self.ready.set()

    def run(self):
        while True:
            req, events, cancelled = self.jobs.get()
            t = time.time()
            if req["question"] == "slow":  # silent for a while, then an answer: a page that waits must get it
                time.sleep(1.3)
                self.left.put(cancelled.is_set())
                events.put({"t": "done", "segs": [{"text": "late"}]})
            else:
                self.left.put(cancelled.wait(10) and time.time() - t)
            events.put(None)


def ask(port, question):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", "/api/chat", json.dumps({"question": question}), {"Content-Type": "application/json"})
    return c, c.getresponse()


def test_stop_is_noticed_while_the_model_is_silent():
    w = Silent()
    w.start()
    server = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(w))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        c, r = ask(server.server_address[1], "slow")
        assert json.loads(r.readline())["segs"][0]["text"] == "late" and w.left.get(timeout=5) is False
        c, r = ask(server.server_address[1], "stopped")
        time.sleep(0.3)
        r.close()
        c.close()
        waited = w.left.get(timeout=12)
        assert waited and waited < 3
    finally:
        server.shutdown()
        server.server_close()
