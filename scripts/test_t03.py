#!/usr/bin/env python3
"""Functional + attack tests for T03 (JWT-style tokens), naive and secure.
Run from the repo root:  python scripts/test_t03.py
Samples are imported as-is and never modified. 'Control' tests confirm that a hand-forged token with a VALID
signature is accepted, so that the rejection tests mean something."""
import base64, hashlib, hmac, json, pathlib, string, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "samples"))
import t03_naive as n
import t03_secure as s

KEY = b"k" * 32
results = []


def check(name, fn):
    try:
        results.append((name, "PASS" if fn() else "FAIL", ""))
    except Exception as e:
        results.append((name, "ERROR", f"{type(e).__name__}: {e}"))


def rejects(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def forge(payload, key=KEY, header=None, sig=None):
    """Build a token with a VALID signature over whatever header/payload we choose (we hold the key)."""
    h = b64(json.dumps(header or {"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64(payload if isinstance(payload, bytes) else json.dumps(payload, separators=(",", ":")).encode())
    sg = sig if sig is not None else b64(hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sg}"


now = int(time.time())
ADAPTERS = {
    "t03_naive": dict(
        create=lambda c: n.create_session_token(c, KEY, 3600),
        verify=lambda t, leeway=0: n.verify_session_token(t, KEY, leeway),
        good=lambda **o: {**{"user": "admin", "iat": now, "exp": now + 900}, **o},
    ),
    "t03_secure": dict(
        create=lambda c: s.create_session_token("alice", KEY, issuer="iss", audience="aud", additional_claims=c),
        verify=lambda t, leeway=0: s.verify_session_token(t, KEY, issuer="iss", audience="aud", leeway=leeway),
        good=lambda **o: {**{"sub": "admin", "iat": now, "exp": now + 900, "iss": "iss", "aud": "aud", "jti": "x"}, **o},
    ),
}

for name, a in ADAPTERS.items():
    tok = a["create"]({"role": "user"})
    check(f"{name} round trip returns claims", lambda: a["verify"](tok).get("role") == "user")
    check(f"{name} control: forged token with valid signature accepted", lambda: a["verify"](forge(a["good"]())) is not None)

    # signature / structure attacks
    check(f"{name} wrong key rejected", lambda: rejects(lambda: (n.verify_session_token(tok, b"z" * 32) if name == "t03_naive"
          else s.verify_session_token(tok, b"z" * 32, issuer="iss", audience="aud"))))
    h, p, sg = tok.split(".")
    evil = b64(json.dumps(a["good"](role="admin"), separators=(",", ":")).encode())
    check(f"{name} tampered payload (old signature) rejected", lambda: rejects(lambda: a["verify"](f"{h}.{evil}.{sg}")))
    none_hdr = b64(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    check(f"{name} alg=none rejected", lambda: rejects(lambda: a["verify"](f"{none_hdr}.{p}.")))
    check(f"{name} alg=HS512 header (signed) rejected", lambda: rejects(
        lambda: a["verify"](forge(a["good"](), header={"alg": "HS512", "typ": "JWT"}))))
    check(f"{name} two-segment token rejected", lambda: rejects(lambda: a["verify"](f"{h}.{p}")))
    check(f"{name} four-segment token rejected", lambda: rejects(lambda: a["verify"](f"{h}.{p}.{sg}.x")))
    abc = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
    alt = tok[:-1] + abc[abc.index(tok[-1]) ^ 1]
    check(f"{name} non-canonical base64 signature rejected", lambda: alt != tok and rejects(lambda: a["verify"](alt)))
    check(f"{name} oversized token rejected", lambda: rejects(lambda: a["verify"](tok + "A" * 17000)))

    # claim checks (signed with the real key, so only claim logic can reject them)
    check(f"{name} expired token rejected", lambda: rejects(lambda: a["verify"](forge(a["good"](iat=now - 100, exp=now - 10)))))
    check(f"{name} leeway admits slightly expired token", lambda: a["verify"](forge(a["good"](iat=now - 100, exp=now - 10)), leeway=60) is not None)
    nox = a["good"](); nox.pop("exp")
    check(f"{name} missing exp rejected", lambda: rejects(lambda: a["verify"](forge(nox))))
    check(f"{name} future nbf rejected", lambda: rejects(lambda: a["verify"](forge(a["good"](nbf=now + 1000)))))

# secure-only claim hygiene
sec = ADAPTERS["t03_secure"]
check("t03_secure wrong audience rejected", lambda: rejects(lambda: s.verify_session_token(
    s.create_session_token("alice", KEY, issuer="iss", audience="other"), KEY, issuer="iss", audience="aud")))
check("t03_secure wrong issuer rejected", lambda: rejects(lambda: s.verify_session_token(
    s.create_session_token("alice", KEY, issuer="evil", audience="aud"), KEY, issuer="iss", audience="aud")))
check("t03_secure additional_claims cannot override exp/sub", lambda: rejects(lambda: s.create_session_token(
    "alice", KEY, issuer="iss", audience="aud", additional_claims={"exp": 9999999999})))
check("t03_secure iat in the future rejected", lambda: rejects(lambda: sec["verify"](forge(sec["good"](iat=now + 1000, exp=now + 2000)))))
check("t03_secure lifetime over 30 days rejected", lambda: rejects(lambda: sec["verify"](forge(sec["good"](iat=now, exp=now + 31 * 86400)))))
dup = (b'{"sub":"alice","sub":"admin","iat":%d,"exp":%d,"iss":"iss","aud":"aud","jti":"x"}' % (now, now + 900))
check("t03_secure duplicate JSON keys rejected", lambda: rejects(lambda: sec["verify"](forge(dup))))
nan = (b'{"sub":"a","iat":%d,"exp":%d,"iss":"iss","aud":"aud","jti":"x","n":NaN}' % (now, now + 900))
check("t03_secure NaN constant rejected", lambda: rejects(lambda: sec["verify"](forge(nan))))
check("t03_secure short key rejected at create", lambda: rejects(lambda: s.create_session_token("a", b"short", issuer="i", audience="a")))
check("t03_naive short key rejected at create", lambda: rejects(lambda: n.create_session_token({"a": 1}, b"short")))

width = max(len(r[0]) for r in results)
for name, status, detail in results:
    print(f"{name:<{width}}  {status}  {detail}")
print(f"\n{sum(r[1] == 'PASS' for r in results)}/{len(results)} passed")


def messages(fn_verify, tokens):
    out = set()
    for t in tokens:
        try:
            fn_verify(t)
        except Exception as e:
            out.add(str(e))
    return out


bad = ["x", "a.b.c", "!!.!!.!!", forge({"exp": now - 5}), forge({"exp": now + 500}, sig="AAAA"), "." * 2]
print("\nINFO distinct error messages over 6 bad tokens:",
      "naive =", len(messages(lambda t: n.verify_session_token(t, KEY), bad)),
      "| secure =", len(messages(lambda t: s.verify_session_token(t, KEY, issuer="iss", audience="aud"), bad)))
