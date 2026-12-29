#!/usr/bin/env python3 -I
# SPDX-License-Identifier: Apache-2.0
"""A second, independent implementation of the deterministic parts of zeyt-drive, in plain Python with no packages:
HKDF (RFC 5869), Ed25519 public keys (RFC 8032), X25519 (RFC 7748) and HPKE's DeriveKeyPair (RFC 9180 §7.1.3).
It prints the values `known_answers` in src/tests.rs pins; run it after changing a label or a derivation."""
import hashlib
import hmac
import unicodedata

P = 2**255 - 19


def hkdf(salt, ikm, info, n=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + t, i + 1
    return out[:n]


def ed25519_public(seed):
    d = -121665 * pow(121666, P - 2, P) % P

    def add(a, b):
        x1, y1, z1, t1 = a
        x2, y2, z2, t2 = b
        e, f = (y1 + x1) * (y2 + x2) % P - (y1 - x1) * (y2 - x2) % P, z1 * 2 * z2 % P - t1 * 2 * d * t2 % P
        g, h = z1 * 2 * z2 % P + t1 * 2 * d * t2 % P, (y1 + x1) * (y2 + x2) % P + (y1 - x1) * (y2 - x2) % P
        return (e * f % P, g * h % P, f * g % P, e * h % P)

    gy = 4 * pow(5, P - 2, P) % P
    x2 = (gy * gy - 1) * pow(d * gy * gy + 1, P - 2, P) % P
    gx = pow(x2, (P + 3) // 8, P)
    if (gx * gx - x2) % P:
        gx = gx * pow(2, (P - 1) // 4, P) % P
    if gx & 1:
        gx = P - gx
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    point, base = (0, 1, 1, 0), (gx, gy, 1, gx * gy % P)
    while a:
        if a & 1:
            point = add(point, base)
        base, a = add(base, base), a >> 1
    x, y, z, _ = point
    zi = pow(z, P - 2, P)
    return int.to_bytes((y * zi % P) | ((x * zi % P & 1) << 255), 32, "little")


def x25519_base(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        da, cb = (x3 - z3) * a % P, (x3 + z3) * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return int.to_bytes(x2 * pow(z2, P - 2, P) % P, 32, "little")


def hpke_public(ikm):
    suite = b"KEM" + (0x20).to_bytes(2, "big")
    prk = hmac.new(b"", b"HPKE-v1" + suite + b"dkp_prk" + ikm, hashlib.sha256).digest()
    info = (32).to_bytes(2, "big") + b"HPKE-v1" + suite + b"sk"
    sk = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return x25519_base(sk)


def name_hash(parent_key, name):
    key = hkdf(b"zeyt-drive-name-hash-v1", parent_key, b"")
    folded = unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).lower())
    return hmac.new(key, folded.encode(), hashlib.sha256).hexdigest()


if __name__ == "__main__":
    print("name hash      ", name_hash(bytes([3] * 32), "Документы"))
    print("device signing ", ed25519_public(hkdf(b"zeyt-drive-device-sign-v1", bytes([5] * 32), b"")).hex())
    print("device HPKE    ", hpke_public(hkdf(b"zeyt-drive-device-hpke-v1", bytes([5] * 32), b"")).hex())
    print("person         ", hpke_public(hkdf(b"zeyt-drive-person-hpke-v1", bytes([6] * 32), b"")).hex())
    print("node history   ", hkdf(b"zeyt-drive-node-history-v1", bytes([3] * 32), b"").hex())
    reuse = hkdf(b"zeyt-drive-reuse-v1", bytes([3] * 32), b"")
    print("reuse id       ", hmac.new(hkdf(b"zeyt-drive-reuse-id-v1", reuse, b""), bytes([9] * 32), hashlib.sha256).hexdigest())
    print("reuse block key", hkdf(b"zeyt-drive-reuse-block-v1", reuse, bytes([9] * 32)).hex())
    print("share          ", hpke_public(hkdf(b"zeyt-drive-share-hpke-v1", bytes([8] * 32), b"")).hex())
    print("share seal     ", hkdf(b"zeyt-drive-share-seal-v1", bytes([8] * 32), bytes([9] * 16)).hex())
    print("share names    ", hkdf(b"zeyt-drive-share-names-v1", bytes([8] * 32), bytes([9] * 16)).hex())
