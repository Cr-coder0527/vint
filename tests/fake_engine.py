"""Stands for vint/neural/worker.py in the tests: same messages, no model. The last user message says what to do."""
import json
import sys
import threading
import time

mode = sys.argv[1] if len(sys.argv) > 1 else "ok"
cancelled = set()
jobs = []


def send(**m):
    print(json.dumps(m, ensure_ascii=False), flush=True)


def run(req):
    rid, said = req["id"], str(req["messages"][-1]["content"])
    if "crash" in said:
        import os
        os._exit(3)
    if "hang" in said:
        time.sleep(60)
    if "fail" in said:
        return send(id=rid, error="ValueError: no")
    for i in range(200 if "long" in said else 3):
        if rid in cancelled:
            return send(id=rid, done=True, finish="cancelled")
        send(id=rid, text=f"w{i} ")
        time.sleep(0.01 if "long" in said else 0)
    send(id=rid, done=True, finish="stop", tokens=3, tps=30.0, memory=1000, peak_memory=2000, seed=req.get("seed"))


if mode == "broken":
    send(ready=False, error="OSError: bad file")
    sys.exit(1)
if mode == "silent":
    time.sleep(60)
if mode == "slow":
    time.sleep(1.2)
send(ready=True, seconds=0.1, memory=1000)
for line in sys.stdin:
    m = json.loads(line)
    if m["op"] == "cancel":
        cancelled.add(m["id"])
    elif m["op"] == "generate":
        threading.Thread(target=run, args=(m,), daemon=True).start()
