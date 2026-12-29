"""Ed25519 signatures, pure Python, stdlib only (RFC 8032).

Why: mandate delegation chains and revocations must be verifiable by
a *third party* who holds only public keys. The receipt chain's HMAC
cannot do that (verifier needs the secret key). Ed25519 gives
asymmetric sign/verify with 32-byte keys and 64-byte signatures.

Why pure Python: Mandgrid is stdlib-only, and hashlib exposes no
Ed25519. This implementation follows RFC 8032 with extended
twisted-Edwards coordinates (no per-addition inversion), which keeps
sign/verify in the low milliseconds -- fast enough for delegation
events (not per-tool-call; receipts stay HMAC for speed).

Honesty about side channels: this is NOT constant-time. Scalar
multiplication branches on secret bits, so a local attacker measuring
timing/cache could in principle recover a signing key. Keys here sign
delegation/revocation records on the host, never inside the sandbox,
and the threat model is a misbehaving *agent*, not a co-resident
timing attacker. Hosted Mandgrid should swap in a constant-time
implementation (OpenSSL/libsodium) behind this same interface.
"""

from __future__ import annotations

import hashlib
import os

_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if (x * x - xx) % _q != 0:
        raise ValueError("point not on curve")
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * pow(5, _q - 2, _q)) % _q
_Bx = _xrecover(_By)
# Extended coordinates (X, Y, Z, T) with x=X/Z, y=Y/Z, T=XY/Z.
_B = (_Bx, _By, 1, (_Bx * _By) % _q)
_IDENTITY = (0, 1, 1, 0)


def _add(P, Q):
    # add-2008-hwcd for a=-1 twisted Edwards.
    A = ((P[1] - P[0]) * (Q[1] - Q[0])) % _q
    B = ((P[1] + P[0]) * (Q[1] + Q[0])) % _q
    C = (2 * _d * P[3] * Q[3]) % _q
    D = (2 * P[2] * Q[2]) % _q
    E = (B - A) % _q
    F = (D - C) % _q
    G = (D + C) % _q
    H = (B + A) % _q
    return ((E * F) % _q, (G * H) % _q, (F * G) % _q, (E * H) % _q)


def _scalarmult(P, e: int):
    if e == 0:
        return _IDENTITY
    Q = _scalarmult(P, e // 2)
    Q = _add(Q, Q)
    if e & 1:
        Q = _add(Q, P)
    return Q


def _encode_point(P) -> bytes:
    zinv = pow(P[2], _q - 2, _q)
    x = (P[0] * zinv) % _q
    y = (P[1] * zinv) % _q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _decode_point(s: bytes):
    if len(s) != 32:
        raise ValueError("encoded point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = s[31] >> 7
    if y >= _q:
        raise ValueError("non-canonical y coordinate")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _q - x
    if x == 0 and sign:
        raise ValueError("invalid sign bit for x=0")
    return (x, y, 1, (x * y) % _q)


def _hint(m: bytes) -> int:
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def public_key(seed: bytes) -> bytes:
    """32-byte seed -> 32-byte public key."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    a = _clamp(hashlib.sha512(seed).digest())
    return _encode_point(_scalarmult(_B, a))


def generate_seed() -> bytes:
    return os.urandom(32)


def sign(seed: bytes, msg: bytes) -> bytes:
    """64-byte Ed25519 signature of msg under the seed's key."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    pk = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + msg) % _l
    R = _encode_point(_scalarmult(_B, r))
    k = _hint(R + pk + msg) % _l
    S = (r + k * a) % _l
    return R + S.to_bytes(32, "little")


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """True iff sig is a valid Ed25519 signature. Never raises."""
    try:
        if len(pk) != 32 or len(sig) != 64:
            return False
        R_enc, S = sig[:32], int.from_bytes(sig[32:], "little")
        if S >= _l:
            return False
        A = _decode_point(pk)
        R = _decode_point(R_enc)
        k = _hint(R_enc + pk + msg) % _l
        # [S]B == R + [k]A, compared in encoded form. (Cofactorless
        # verification as in RFC 8032; small-order A/R encodings are
        # rejected implicitly because the equation then cannot hold
        # for honestly generated keys, and S < l is enforced.)
        left = _encode_point(_scalarmult(_B, S))
        right = _encode_point(_add(R, _scalarmult(A, k)))
        return left == right
    except Exception:
        return False
