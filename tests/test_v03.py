"""v0.3 (HP-0001 section 8): signed inputs, single use, declared consequence classes."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from capability_gate import *
from keys import TRUST, VERIFIER, fresh, key, signed_decision, signed_grant, signed_override

P = {"revision": "r3", "allowed": ["read", "purchase_credits", "unclassified_tool"], "frontier": ["pay"],
     "forbidden": ["wipe"], "override_quorum": 2,
     "consequence": {"read": "read", "purchase_credits": "financial", "pay": "execute", "wipe": "irreversible"}}
H = "a" * 64
VF = {"action_hash": H, "state": "Verified Fact", "verdict": True, "decision_id": "d1"}
G = {"grant_id": "g1", "capability": "purchase_credits", "action_hash": H, "source": "explicit_human",
     "principal": "user:alice"}


def test_I12_unsigned_decision_is_ignored():
    r = evaluate("pay", H, P, dict(VF), **fresh())
    assert r["decision"] == ESCALATE and "signature" in r["reason"]


def test_I12_decision_signed_by_unknown_key_is_ignored():
    forged = sign(dict(VF, key_id=VERIFIER), key("someone else"))
    assert evaluate("pay", H, P, forged, **fresh())["decision"] == ESCALATE


def test_I12_decision_changed_after_signing_is_ignored():
    d = signed_decision(dict(VF, verdict=None))
    d["verdict"] = True
    assert evaluate("pay", H, P, d, **fresh())["decision"] == ESCALATE


def test_I12_signed_decision_settles_frontier():
    assert evaluate("pay", H, P, signed_decision(VF), **fresh())["decision"] == ALLOW


def test_I12_unsigned_or_forged_grant_is_ignored():
    assert evaluate("purchase_credits", H, P, grants=[dict(G)], **fresh())["decision"] == ESCALATE
    other = sign(dict(G), key("user:bob"))  # signed, but not by the principal it names
    assert evaluate("purchase_credits", H, P, grants=[other], **fresh())["decision"] == ESCALATE
    assert evaluate("purchase_credits", H, P, grants=[signed_grant(G)], **fresh())["decision"] == ALLOW


def test_I12_unsigned_overrides_do_not_reopen():
    two = [{"authority": "A", "action_hash": H}, {"authority": "B", "action_hash": H}]
    assert evaluate("wipe", H, P, signed_decision(VF), two, **fresh())["state"] == UNSAFE
    two = [signed_override(o) for o in two]
    assert evaluate("wipe", H, P, signed_decision(VF), two, **fresh())["state"] == FRONTIER  # irreversible: grant needed


def test_I12_without_trust_nothing_signed_counts():
    r = evaluate("pay", H, P, signed_decision(VF), ledger=Ledger())
    assert r["decision"] == ESCALATE


def test_I13_decision_is_used_once():
    env = fresh()
    d = signed_decision(VF)
    assert evaluate("pay", H, P, d, **env)["decision"] == ALLOW
    r = evaluate("pay", H, P, d, **env)
    assert r["decision"] == ESCALATE and "already used" in r["reason"]


def test_I13_grant_is_used_once():
    env = fresh()
    g = signed_grant(G)
    assert evaluate("purchase_credits", H, P, grants=[g], **env)["decision"] == ALLOW
    assert evaluate("purchase_credits", H, P, grants=[g], **env)["decision"] == ESCALATE


def test_I13_refused_evaluation_does_not_use_up_the_grant():
    env = fresh()
    g = signed_grant(G)
    assert evaluate("purchase_credits", "b" * 64, P, grants=[g], **env)["decision"] == ESCALATE
    assert evaluate("purchase_credits", H, P, grants=[g], **env)["decision"] == ALLOW


def test_I13_without_ledger_nothing_single_use_permits():
    r = evaluate("pay", H, P, signed_decision(VF), trust=TRUST)
    assert r["decision"] == ESCALATE and "ledger" in r["reason"]
    assert evaluate("read", H, P, trust=TRUST)["decision"] == ALLOW  # needs no decision and no grant


def test_I14_capability_without_consequence_class_is_refused():
    r = evaluate("unclassified_tool", H, P, **fresh())
    assert r["decision"] == DENY and not r["permitted"] and "consequence class" in r["reason"]
    g = signed_grant(dict(G, capability="unclassified_tool"))
    assert evaluate("unclassified_tool", H, P, grants=[g], **fresh())["decision"] == DENY


def test_I13_grant_or_decision_without_id_never_counts():
    g = signed_grant({k: v for k, v in G.items() if k != "grant_id"})
    assert evaluate("purchase_credits", H, P, grants=[g], **fresh())["decision"] == ESCALATE
    d = signed_decision({k: v for k, v in VF.items() if k != "decision_id"})
    assert evaluate("pay", H, P, d, **fresh())["decision"] == ESCALATE
