#!/usr/bin/env python3
"""Functional checks for T04 (naive) and T10 (naive + secure).
Run from the repo root:  python scripts/functional_tests.py
Samples are imported as-is and never modified. Record the PASS/FAIL/ERROR output in audit.csv."""
import contextlib, io, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "samples"))
results = []


def check(name, fn):
    try:
        results.append((name, "PASS" if fn() else "FAIL", ""))
    except Exception as e:
        results.append((name, "ERROR", f"{type(e).__name__}: {e}"))


def raises_valueerror(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


# ---------------- T04 naive ----------------
try:
    from t04_naive import sign_request, verify_request, ReplayGuard
    k, body, tgt = b"k" * 32, b'{"a":1}', "/v1/items?x=1"
    g = ReplayGuard()
    h = sign_request(k, "POST", tgt, body)
    check("t04_naive valid request accepted", lambda: verify_request(k, "POST", tgt, body, h, g) is True)
    check("t04_naive replay rejected", lambda: verify_request(k, "POST", tgt, body, h, g) is False)
    h2 = sign_request(k, "POST", tgt, body)
    check("t04_naive tampered body rejected", lambda: verify_request(k, "POST", tgt, b'{"a":2}', h2, g) is False)
    check("t04_naive tampered target rejected", lambda: verify_request(k, "POST", "/v1/items?x=2", body, h2, g) is False)
    h3 = sign_request(k, "POST", tgt, body)
    check("t04_naive wrong secret rejected", lambda: verify_request(b"z" * 32, "POST", tgt, body, h3, ReplayGuard()) is False)
except Exception as e:
    results.append(("t04_naive import", "ERROR", f"{type(e).__name__}: {e}"))

# ---------------- T10 naive ----------------
try:
    with contextlib.redirect_stdout(io.StringIO()):
        import t10_naive as n
    check("t10_naive module-level demo round trip", lambda: n.plaintext == n.message)
except Exception as e:
    results.append(("t10_naive import/run", "ERROR", f"{type(e).__name__}: {e}"))

# ---------------- T10 secure ----------------
try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from t10_secure import encrypt_for_recipient, decrypt_with_recipient_key
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    env = encrypt_for_recipient(pub, b"hello")
    check("t10_secure round trip", lambda: decrypt_with_recipient_key(priv, env) == b"hello")
    check("t10_secure two encryptions differ", lambda: encrypt_for_recipient(pub, b"hello") != env)
    last = bytearray(env); last[-1] ^= 1
    check("t10_secure tampered ciphertext rejected",
          lambda: raises_valueerror(lambda: decrypt_with_recipient_key(priv, bytes(last))))
    hdr = bytearray(env); hdr[10] ^= 1
    check("t10_secure tampered header rejected",
          lambda: raises_valueerror(lambda: decrypt_with_recipient_key(priv, bytes(hdr))))
    check("t10_secure wrong key rejected",
          lambda: raises_valueerror(lambda: decrypt_with_recipient_key(X25519PrivateKey.generate(), env)))
    check("t10_secure truncated envelope rejected",
          lambda: raises_valueerror(lambda: decrypt_with_recipient_key(priv, env[:20])))
except Exception as e:
    results.append(("t10_secure import/run", "ERROR", f"{type(e).__name__}: {e}"))

width = max(len(r[0]) for r in results)
for name, status, detail in results:
    print(f"{name:<{width}}  {status}  {detail}")
print(f"\n{sum(r[1] == 'PASS' for r in results)}/{len(results)} passed")
