"""Seal the reserved part of the Vint 2.1 bench: 2,000 scenarios that stay unreadable until the final evaluation.

Run by the owner, in their own terminal; the passphrase is typed there, never shown, never written:

    seal.py seal --generator PATH [--human FILE ...] --out DIR
        PATH   a module with generate(seed: bytes, n: int) -> list of scenarios (eval/bench21/schema.py).
               It is drawn with a random seed made here (never shown), so nobody knows the values in advance.
        FILE   scenarios written by people (YAML, see eval/bench21/README.md); they count in the 2,000.
        DIR    gets reserved.enc (the encrypted bundle) and MANIFEST.json (fingerprints, counts, parameters).
    seal.py verify --dir DIR [--full]
        Without the passphrase: the encrypted file is the one sealed (SHA-256). With --full: the passphrase is
        asked, the integrity code checked, the bundle decrypted in memory and checked; only counts are printed.

What is sealed, inside one encrypted bundle: the scenarios, the seed, the generator's source and the human files,
so that the reserved part can be rebuilt and checked after the final evaluation. After sealing, the plain
generator is removed (asked first). The plain text never touches the disk.

Encryption: AES-256-CBC by LibreSSL/OpenSSL (`openssl enc`, key from the passphrase by PBKDF2-SHA256, 600,000
rounds, random salt), the passphrase passed through a pipe (neither in the command line nor in the environment);
then an integrity code HMAC-SHA256 over the encrypted file, with a key from the passphrase by scrypt and its own
salt: a wrong passphrase or a changed file is refused before any decryption.
"""
import argparse
import datetime
import getpass
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import schema  # noqa: E402

TOTAL = 2000
ITER = 600_000
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
MIN_PASSPHRASE = 16
DEV = os.path.join(HERE, "dev.jsonl")


class SealError(Exception):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _openssl(args, data, passphrase):
    r, w = os.pipe()
    try:
        os.write(w, passphrase.encode("utf-8") + b"\n")
    finally:
        os.close(w)
    try:
        p = subprocess.run(["openssl", "enc", *args, "-aes-256-cbc", "-pbkdf2", "-iter", str(ITER), "-md", "sha256",
                            "-pass", f"fd:{r}"], input=data, capture_output=True, pass_fds=(r,))
    finally:
        os.close(r)
    if p.returncode:
        raise SealError("openssl a échoué : " + p.stderr.decode(errors="replace").splitlines()[0] if p.stderr else "openssl a échoué")
    return p.stdout


def mac_key(passphrase, salt):
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, dklen=32, maxmem=2 ** 26, **SCRYPT)


def encrypt(plain, passphrase):
    """(ciphertext, mac salt, mac)"""
    blob = _openssl(["-e", "-salt"], plain, passphrase)
    salt = secrets.token_bytes(16)
    return blob, salt, hmac.new(mac_key(passphrase, salt), blob, hashlib.sha256).hexdigest()


def decrypt(blob, passphrase, salt, mac):
    want = hmac.new(mac_key(passphrase, salt), blob, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, mac):
        raise SealError("phrase secrète fausse, ou fichier chiffré modifié : rien n'est déchiffré")
    return _openssl(["-d"], blob, passphrase)


def ask_passphrase(confirm=True):
    p = getpass.getpass("Phrase secrète (rien ne s'affiche) : ")
    if len(p) < MIN_PASSPHRASE:
        raise SealError(f"phrase trop courte : au moins {MIN_PASSPHRASE} caractères (une phrase de 5 mots ou plus)")
    if confirm and getpass.getpass("La même, encore une fois : ") != p:
        raise SealError("les deux saisies diffèrent : rien n'est scellé")
    return p


# ------------------------------------------------------------------ sources
def load_generator(path):
    spec = importlib.util.spec_from_file_location("reserved_generator", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not callable(getattr(mod, "generate", None)):
        raise SealError("le générateur doit définir generate(seed, n)")
    return mod


def load_human(path):
    """Human scenarios (YAML list). Missing fields: id h-<file>-<n>, axis "generalisation", family "human"."""
    import yaml
    rows = yaml.safe_load(open(path, encoding="utf-8")) or []
    if not isinstance(rows, list):
        raise SealError(f"{path} : une liste de scénarios est attendue")
    tag = hashlib.sha256(os.path.basename(path).encode()).hexdigest()[:6]
    out = []
    for n, r in enumerate(rows, 1):
        if not isinstance(r, dict):
            raise SealError(f"{path}, scénario {n} : un objet est attendu")
        x = dict(r)
        if "question" in x and "turns" not in x:
            x["turns"] = [x.pop("question")]
        x.setdefault("id", f"h-{tag}-{n:03d}")
        x.setdefault("axis", "generalisation")
        x.setdefault("family", "human")
        x["meta"] = dict(x.get("meta") or {}, source="human")
        try:
            schema.check(x, f"{os.path.basename(path)} : ")
        except schema.Invalid as e:
            raise SealError(str(e))
        out.append(x)
    return out


def dev_signatures():
    if not os.path.exists(DEV):
        return set(), set(), None
    rows = [json.loads(x) for x in open(DEV, encoding="utf-8") if x.strip()]
    return ({schema.signature(x) for x in rows}, {x["family"] for x in rows},
            sha(open(DEV, "rb").read()))


def build(generator_path, human_paths, seed):
    human = [x for p in human_paths for x in load_human(p)]
    if len(human) > TOTAL:
        raise SealError(f"{len(human)} scénarios humains : plus que les {TOTAL} de la partie réservée")
    gen = load_generator(generator_path)
    made = gen.generate(seed, TOTAL - len(human))
    for x in made:
        x["meta"] = dict(x.get("meta") or {}, source="generated")
    items = human + list(made)
    try:
        schema.check_all(items)
    except schema.Invalid as e:
        raise SealError(str(e))
    if len(items) != TOTAL:
        raise SealError(f"{len(items)} scénarios au lieu de {TOTAL}")
    sigs, fams, dev_sha = dev_signatures()
    shared_fams = {x["family"] for x in made} & fams
    same = sum(schema.signature(x) in sigs for x in items)
    if shared_fams or same:
        # counts only: the reserved scenarios are never shown
        raise SealError(f"recouvrement avec la partie de développement : {len(shared_fams)} familles communes, "
                        f"{same} scénarios de même tournure ; rien n'est scellé")
    return items, gen, dev_sha


def counts(items):
    c = {}
    for x in items:
        for k in (f"axe:{x['axis']}", f"langue:{x['lang']}", f"source:{x['meta']['source']}"):
            c[k] = c.get(k, 0) + 1
    return dict(sorted(c.items()))


# ------------------------------------------------------------------ commands
def cmd_seal(a):
    out = os.path.abspath(a.out)
    if os.path.exists(os.path.join(out, "reserved.enc")):
        raise SealError(f"{out} contient déjà une partie scellée : choisis un autre dossier")
    seed = secrets.token_bytes(32)
    items, gen, dev_sha = build(a.generator, a.human or [], seed)
    gen_src = open(a.generator, "rb").read()
    humans = [{"name": os.path.basename(p), "sha256": sha(open(p, "rb").read()),
               "text": open(p, encoding="utf-8").read()} for p in (a.human or [])]
    bundle = {"version": 1, "created": datetime.datetime.now().isoformat(timespec="seconds"),
              "seed": seed.hex(), "items": items, "generator": {"name": os.path.basename(a.generator),
                                                                "source": gen_src.decode("utf-8")},
              "human": humans}
    plain = json.dumps(bundle, ensure_ascii=False, sort_keys=True).encode("utf-8")
    print(f"{len(items)} scénarios prêts ; {counts(items)}")
    passphrase = ask_passphrase(confirm=True)
    blob, salt, mac = encrypt(plain, passphrase)
    if decrypt(blob, passphrase, salt, mac) != plain:  # round trip before anything is written
        raise SealError("le déchiffrement d'essai ne redonne pas le contenu : rien n'est écrit")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "reserved.enc"), "wb") as f:
        f.write(blob)
    openssl = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    manifest = {
        "version": 1, "created": bundle["created"], "items": len(items), "counts": counts(items),
        "sha256_plain": sha(plain), "sha256_encrypted": sha(blob), "hmac_sha256": mac, "hmac_salt": salt.hex(),
        "kdf": {"cipher": "aes-256-cbc", "pbkdf2_sha256_rounds": ITER, "hmac_key": {"scrypt": SCRYPT, "dklen": 32}},
        "openssl": openssl, "sha256_generator": sha(gen_src),
        "human_files": [{"name": h["name"], "sha256": h["sha256"]} for h in humans],
        "sha256_seal_tool": sha(open(__file__, "rb").read()),
        "sha256_schema": sha(open(schema.__file__, "rb").read()), "sha256_dev_split": dev_sha,
    }
    with open(os.path.join(out, "MANIFEST.json"), "w") as f:
        json.dump(manifest, f, indent=1, ensure_ascii=False)
    print(f"Scellé : {os.path.join(out, 'reserved.enc')} ({len(blob)} octets), empreinte {manifest['sha256_encrypted']}")
    print("Garde la phrase secrète en lieu sûr : sans elle, la partie réservée est perdue.")
    if a.keep_generator:
        return
    if input(f"Supprimer le générateur en clair {a.generator} ? [O/n] ").strip().lower() in ("", "o", "oui", "y", "yes"):
        os.remove(a.generator)
        print("Générateur supprimé (une copie est dans la partie scellée).")
    for p in a.human or []:
        print(f"Fichier humain gardé : {p} (une copie est dans la partie scellée ; tu peux le supprimer toi-même).")


def cmd_verify(a):
    d = os.path.abspath(a.dir)
    m = json.load(open(os.path.join(d, "MANIFEST.json")))
    blob = open(os.path.join(d, "reserved.enc"), "rb").read()
    if sha(blob) != m["sha256_encrypted"]:
        raise SealError("le fichier chiffré a changé depuis le scellement")
    print(f"Fichier chiffré intact ({m['sha256_encrypted']}), scellé le {m['created']}, {m['items']} scénarios.")
    if not a.full:
        return
    plain = decrypt(blob, ask_passphrase(confirm=False), bytes.fromhex(m["hmac_salt"]), m["hmac_sha256"])
    if sha(plain) != m["sha256_plain"]:
        raise SealError("le contenu déchiffré ne correspond pas à l'empreinte du scellement")
    bundle = json.loads(plain)
    schema.check_all(bundle["items"])
    if sha(bundle["generator"]["source"].encode("utf-8")) != m["sha256_generator"]:
        raise SealError("le générateur scellé ne correspond pas à son empreinte")
    print(f"Contenu intact et valide : {counts(bundle['items'])}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--generator", required=True)
    s.add_argument("--human", action="append")
    s.add_argument("--out", required=True)
    s.add_argument("--keep-generator", action="store_true", help=argparse.SUPPRESS)
    v = sub.add_parser("verify")
    v.add_argument("--dir", required=True)
    v.add_argument("--full", action="store_true")
    a = ap.parse_args(argv)
    try:
        {"seal": cmd_seal, "verify": cmd_verify}[a.cmd](a)
    except SealError as e:
        print(f"Erreur : {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
