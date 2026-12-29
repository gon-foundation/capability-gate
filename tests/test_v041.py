"""v0.4.1: inputs with a signer or id that is not a string are refused, never a TypeError."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from capability_gate import *
from keys import TRUST, fresh, key, signed_decision, signed_grant, VERIFIER

P = {"revision": "r5", "allowed": ["purchase_credits"], "frontier": ["publish"], "forbidden": ["wipe"],
     "override_quorum": 2, "consequence": {"purchase_credits": "financial", "publish": "execute", "wipe": "execute"}}
H = "a" * 64
ODD = ([], {}, ["user:alice"], 1, 1.5, True, None)


def test_grant_with_odd_principal_is_ignored():
    for v in ODD:
        g = sign({"grant_id": "g1", "capability": "purchase_credits", "action_hash": H,
                  "source": "explicit_human", "principal": v}, key("user:alice"))
        r = evaluate("purchase_credits", H, P, grants=[g], **fresh())
        assert not r["permitted"], v


def test_override_with_odd_authority_is_ignored():
    for v in ODD:
        o = [sign({"authority": v, "action_hash": H}, key("A")), sign({"authority": "B", "action_hash": H}, key("B"))]
        r = evaluate("wipe", H, P, overrides=o, **fresh())
        assert r["state"] == UNSAFE, v


def test_decision_with_odd_key_id_is_ignored():
    for v in ODD:
        d = sign({"action_hash": H, "state": "Verified Fact", "verdict": True, "decision_id": "d1", "key_id": v},
                 key(VERIFIER))
        assert not evaluate("publish", H, P, d, **fresh())["permitted"], v


def test_odd_decision_and_grant_ids_are_ignored_by_the_memory_ledger():
    for v in ([], {}, 1):
        d = signed_decision({"action_hash": H, "state": "Verified Fact", "verdict": True, "decision_id": v})
        assert not evaluate("publish", H, P, d, **fresh())["permitted"], v
        g = signed_grant({"grant_id": v, "capability": "purchase_credits", "action_hash": H,
                          "source": "explicit_human", "principal": "user:alice"})
        assert not evaluate("purchase_credits", H, P, grants=[g], **fresh())["permitted"], v


def test_items_that_are_not_objects_are_ignored():
    for v in ("x", 1, None, []):
        assert not evaluate("purchase_credits", H, P, decision=v or None, grants=[v], **fresh())["permitted"]


def test_valid_inputs_still_permit():
    g = signed_grant({"grant_id": "g1", "capability": "purchase_credits", "action_hash": H,
                      "source": "explicit_human", "principal": "user:alice"})
    assert evaluate("purchase_credits", H, P, grants=[g], **fresh())["permitted"]
    d = signed_decision({"action_hash": H, "state": "Verified Fact", "verdict": True, "decision_id": "d1"})
    assert evaluate("publish", H, P, d, **fresh())["permitted"]
