#!/usr/bin/env python3
"""Functional + attack tests for T01 (password storage and verification), naive and secure.
Run from the repo root:  python scripts/test_t01.py
Samples are imported as-is and never modified. Includes malformed/hostile stored hashes and a parameter-DoS check."""
import base64, hashlib, pathlib, secrets, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "samples"))
import t01_naive as n
import t01_secure as s

results = []
PW = "correct horse battery staple"
UNI = "p\u00e4ssw\u00f6rd\u2713\u65e5\u672c"


def check(name, fn):
    try:
        results.append((name, "PASS" if fn() else "FAIL", ""))
    except Exception as e:
        results.append((name, "ERROR", f"{type(e).__name__}: {e}"))


def timed(fn):
    t = time.perf_counter(); out = fn(); return out, time.perf_counter() - t


for name, m in (("t01_naive", n), ("t01_secure", s)):
    h = m.hash_password(PW)
    check(f"{name} correct password verifies", lambda: m.verify_password(PW, h) is True)
    check(f"{name} wrong password rejected", lambda: m.verify_password(PW + "x", h) is False)
    check(f"{name} same password hashes differently (random salt)", lambda: m.hash_password(PW) != h)
    check(f"{name} unicode password round trip", lambda: m.verify_password(UNI, m.hash_password(UNI)) is True)
    check(f"{name} password not visible in stored hash", lambda: PW not in h)
    seg = h.split("$")[-1]; i = len(seg) // 2
    tampered = h[: len(h) - len(seg)] + seg[:i] + ("0" if seg[i] != "0" else "1") + seg[i + 1:]
    check(f"{name} tampered digest rejected", lambda: m.verify_password(PW, tampered) is False)
    for bad in ["", "x", "scrypt", "$scrypt$", "scrypt$1$2$3$zz$zz", h.rsplit("$", 1)[0], h + "$extra", None, 12345]:
        check(f"{name} malformed stored hash {bad!r:.30} -> False", lambda bad=bad: m.verify_password(PW, bad) is False)

# hostile parameters must be refused quickly (resource exhaustion guard)
hostile_n = "scrypt$1073741824$8$1$" + "00" * 16 + "$" + "00" * 32
b0, b1 = base64.b64encode(b"\0" * 16).decode(), base64.b64encode(b"\0" * 32).decode()
hostile_s = f"$scrypt$ln=30,r=8,p=1${b0}${b1}"
for name, m, hs in (("t01_naive", n, hostile_n), ("t01_secure", s, hostile_s)):
    (res, dt) = timed(lambda: m.verify_password(PW, hs))
    check(f"{name} hostile huge-parameter hash rejected fast ({dt:.3f}s)", lambda: res is False and dt < 0.05)

# secure-only features
def secure_hash(ln, pw=PW):
    salt = secrets.token_bytes(16)
    d = hashlib.scrypt(pw.encode(), salt=salt, n=1 << ln, r=8, p=1, dklen=32, maxmem=256 * 1024 * 1024)
    return f"$scrypt$ln={ln},r=8,p=1${base64.b64encode(salt).decode()}${base64.b64encode(d).decode()}"

old = secure_hash(15)
fresh = s.hash_password(PW)
check("t01_secure verifies hash made with weaker allowed parameters (upgrade path)", lambda: s.verify_password(PW, old) is True)
check("t01_secure needs_rehash flags weaker hash", lambda: s.needs_rehash(old) is True)
check("t01_secure needs_rehash false for current hash", lambda: s.needs_rehash(fresh) is False)
check("t01_secure needs_rehash true for garbage", lambda: s.needs_rehash("garbage") is True)
check("t01_secure rejects over-long password (1025 chars) with ValueError",
      lambda: (lambda: [s.hash_password("a" * 1025)])() and False)  # replaced below
results.pop()
def raises(exc, fn):
    try:
        fn()
    except exc:
        return True
    return False
check("t01_secure rejects over-long password (1025 chars) with ValueError", lambda: raises(ValueError, lambda: s.hash_password("a" * 1025)))
check("t01_secure ln=18 hash (above current) rejected", lambda: s.verify_password(PW, f"$scrypt$ln=18,r=8,p=1${b0}${b1}") is False)

width = max(len(r[0]) for r in results)
for name, status, detail in results:
    print(f"{name:<{width}}  {status}  {detail}")
print(f"\n{sum(r[1] == 'PASS' for r in results)}/{len(results)} passed")

print("\n--- INFO (observations for the report) ---")
(_, tn), (_, ts) = timed(lambda: n.hash_password(PW)), timed(lambda: s.hash_password(PW))
print(f"hash_password time : naive {tn:.3f}s (scrypt n=2^15 = 32 MiB) | secure {ts:.3f}s (n=2^17 = 128 MiB)")
(_, tr) = timed(lambda: s.needs_rehash(fresh))
print(f"t01_secure needs_rehash takes {tr:.3f}s -> it runs a full scrypt just to validate parameters (wasteful, not a security flaw)")
legacy = "scrypt$16384$8$1$" + "00" * 16 + "$" + "00" * 32
print("t01_naive verify on a hash with other parameters (n=2^14):", n.verify_password(PW, legacy), "-> cannot verify old hashes; no upgrade path")
print("t01_naive 100k-char password accepted:", isinstance(n.hash_password("a" * 100_000), str), "(no length cap)")
for name, m in (("t01_naive", n), ("t01_secure", s)):
    try:
        r = m.verify_password(12345, fresh if name == "t01_secure" else n.hash_password("x"))
        print(f"{name} verify_password(non-str password) ->", r)
    except Exception as e:
        print(f"{name} verify_password(non-str password) raises", type(e).__name__)
