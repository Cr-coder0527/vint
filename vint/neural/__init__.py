"""The neural models Vint can write with, besides its own (vint/model.py).

engines.json (vint/models) names them; registry.py finds one on this machine and says what it is;
client.py runs it in a process of its own (worker.py); a profile's manifest says which one it uses.
Vint never answers with another model than the one the profile names: when it cannot run, it says so."""
