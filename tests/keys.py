"""Deterministic test keys and helpers to sign the inputs of the gate (never use outside tests)."""
import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from capability_gate import Ledger, sign


def key(name):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"capability-gate test key " + name.encode()).digest())


def pub(name):
    return base64.b64encode(key(name).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


VERIFIER = "verifier:test"
TRUST = {
    "verifiers": {VERIFIER: pub(VERIFIER)},
    "principals": {p: pub(p) for p in ("user:alice", "user:bob")},
    "authorities": {a: pub(a) for a in ("A", "B", "C")},
}


def signed_decision(d):
    return sign(dict(d, key_id=VERIFIER), key(VERIFIER))


def signed_grant(g):
    return sign(g, key(g.get("principal") or "user:alice"))


def signed_override(o):
    return sign(o, key(o["authority"]))


def fresh():
    return {"trust": TRUST, "ledger": Ledger()}
