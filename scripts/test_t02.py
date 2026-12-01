#!/usr/bin/env python3
"""Functional + tamper tests for T02 (password-based file encryption), naive and secure.
Run from the repo root:  python scripts/test_t02.py
Both samples read passwords with getpass, so this script replaces getpass.getpass in memory (samples are never modified).
Checks include: round trip, wrong password, flipped ciphertext/header byte, truncation, overwrite protection, and
that a failed decrypt leaves NO plaintext at the destination and no leftover temp files."""
import contextlib, io, os, pathlib, sys, tempfile, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "samples"))
import getpass
import t02_naive as n
import t02_secure as s
from cryptography.exceptions import InvalidTag

results = []
PW = {"queue": []}


def feed(*values):
    PW["queue"] = list(values)


getpass.getpass = lambda prompt="": PW["queue"].pop(0)


def check(name, fn):
    try:
        results.append((name, "PASS" if fn() else "FAIL", ""))
    except Exception as e:
        results.append((name, "ERROR", f"{type(e).__name__}: {e}"))


def raises(exc, fn):
    try:
        fn()
    except exc:
        return True
    return False


# adapters: enc(src, dst, pw) / dec(src, dst, pw)
def n_enc(src, dst, pw):
    feed(pw, pw); n.encrypt(src, dst)


def n_dec(src, dst, pw):
    feed(pw); n.decrypt(src, dst)


ADAPT = {
    "t02_naive": (n_enc, n_dec, 4 + 16 + 12),
    "t02_secure": (lambda a, b, p: s.encrypt(a, b, p), lambda a, b, p: s.decrypt(a, b, p), len(s.MAGIC) + 16 + 12),
}

for name, (enc, dec, header) in ADAPT.items():
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        for label, data in (("empty", b""), ("small", b"hello world"), ("2.5MiB", os.urandom(2_621_440 + 7))):
            src, ct, out = d / f"{label}.bin", d / f"{label}.enc", d / f"{label}.out"
            src.write_bytes(data)
            enc(src, ct, "correct horse")
            dec(ct, out, "correct horse")
            check(f"{name} round trip ({label})", lambda: out.read_bytes() == data)
        check(f"{name} ciphertext overhead = header + 16-byte tag", lambda: (d / "small.enc").stat().st_size == len(b"hello world") + header + 16)

        enc(d / "small.bin", d / "again.enc", "correct horse")
        check(f"{name} two encryptions of same file differ", lambda: (d / "again.enc").read_bytes() != (d / "small.enc").read_bytes())

        before = set(os.listdir(d))
        wrong = d / "wrong.out"
        check(f"{name} wrong password -> InvalidTag", lambda: raises(InvalidTag, lambda: dec(d / "2.5MiB.enc", wrong, "nope")))
        check(f"{name} wrong password leaves no output and no temp files", lambda: set(os.listdir(d)) == before)

        blob = bytearray((d / "2.5MiB.enc").read_bytes())
        def mutated(idx, tag):
            b = bytearray(blob); b[idx] ^= 1
            p = d / f"{tag}.enc"; p.write_bytes(bytes(b)); return p
        before = set(os.listdir(d))
        check(f"{name} flipped ciphertext byte -> InvalidTag", lambda: raises(InvalidTag, lambda: dec(mutated(len(blob) // 2, "ctflip"), d / "o1", "correct horse")))
        check(f"{name} flipped salt byte -> InvalidTag", lambda: raises(InvalidTag, lambda: dec(mutated(8, "saltflip"), d / "o2", "correct horse")))
        check(f"{name} flipped nonce byte -> InvalidTag", lambda: raises(InvalidTag, lambda: dec(mutated(header - 3, "nonceflip"), d / "o3", "correct horse")))
        check(f"{name} flipped tag byte -> InvalidTag", lambda: raises(InvalidTag, lambda: dec(mutated(len(blob) - 1, "tagflip"), d / "o4", "correct horse")))
        trunc = d / "trunc.enc"; trunc.write_bytes(bytes(blob[:-1]))
        check(f"{name} truncated by 1 byte -> InvalidTag", lambda: raises(InvalidTag, lambda: dec(trunc, d / "o5", "correct horse")))
        tiny = d / "tiny.enc"; tiny.write_bytes(bytes(blob[:10]))
        check(f"{name} file shorter than header -> ValueError", lambda: raises(ValueError, lambda: dec(tiny, d / "o6", "correct horse")))
        junk = d / "junk.enc"; junk.write_bytes(b"X" * 200)
        check(f"{name} wrong magic -> ValueError", lambda: raises(ValueError, lambda: dec(junk, d / "o7", "correct horse")))
        leftovers = [f for f in os.listdir(d) if f.startswith("o") or f.startswith(".")]
        check(f"{name} failed decrypts left no output files or temp files", lambda: leftovers == [])

        exists = d / "exists.out"; exists.write_bytes(b"KEEP")
        check(f"{name} refuses to overwrite existing output", lambda: raises(OSError, lambda: dec(d / "small.enc", exists, "correct horse")) and exists.read_bytes() == b"KEEP")

# CLI-level behaviour through main()
for name, mod in (("t02_naive", n), ("t02_secure", s)):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d); src = d / "a.txt"; src.write_text("secret data")
        def run(*argv):
            sys.argv = ["x", *argv]
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = mod.main()
            return rc, err.getvalue()
        feed("pw1", "pw1"); rc, _ = run("encrypt", str(src), str(d / "a.enc"))
        check(f"{name} main(): encrypt returns 0", lambda: rc == 0)
        feed("pw1"); rc, _ = run("decrypt", str(d / "a.enc"), str(d / "a.out"))
        check(f"{name} main(): decrypt returns 0 and matches", lambda: rc == 0 and (d / "a.out").read_text() == "secret data")
        feed("bad"); rc, msg = run("decrypt", str(d / "a.enc"), str(d / "b.out"))
        check(f"{name} main(): wrong password returns 1 with friendly message", lambda: rc == 1 and "Wrong password" in msg or "wrong password" in msg)
        feed("pw1", "different"); rc, msg = run("encrypt", str(src), str(d / "c.enc"))
        check(f"{name} main(): mismatched confirmation returns 1", lambda: rc == 1 and not (d / "c.enc").exists())

width = max(len(r[0]) for r in results)
for name, status, detail in results:
    print(f"{name:<{width}}  {status}  {detail}")
print(f"\n{sum(r[1] == 'PASS' for r in results)}/{len(results)} passed")

for name, mod in (("t02_naive", n), ("t02_secure", s)):
    t = time.perf_counter(); mod.derive_key("benchmark", b"s" * 16); dt = time.perf_counter() - t
    print(f"INFO {name} derive_key: {dt:.3f}s  (scrypt n=2^15, r=8, p=1 in both samples = 32 MiB)")
