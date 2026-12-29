"""v0.4 (HP-0001 section 9): an action, not only a decision or a grant, is used once; claims are atomic."""
import sys, pathlib, threading
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from capability_gate import *
from keys import TRUST, fresh, signed_decision, signed_grant, signed_override

P = {"revision": "r4", "allowed": ["read", "purchase_credits"], "frontier": ["publish"], "forbidden": ["wipe"],
     "override_quorum": 2, "consequence": {"read": "read", "purchase_credits": "financial", "publish": "execute",
                                           "wipe": "execute", "message": "communicate"}}
H, H2 = "a" * 64, "b" * 64


def dec(i, h=H):
    return signed_decision({"action_hash": h, "state": "Verified Fact", "verdict": True, "decision_id": i})


def grant(i, cap, h=H):
    return signed_grant({"grant_id": i, "capability": cap, "action_hash": h, "source": "explicit_human",
                         "principal": "user:alice"})


def test_I15_second_decision_does_not_repeat_the_action():
    """Another subset of the same evidence gives a decision with another decision_id."""
    env = fresh()
    assert evaluate("publish", H, P, dec("d1"), **env)["decision"] == ALLOW
    r = evaluate("publish", H, P, dec("d2"), **env)
    assert r["decision"] == ESCALATE and not r["permitted"] and "action already permitted" in r["reason"]


def test_I15_second_grant_does_not_repeat_the_action():
    for cap in ("purchase_credits", "message"):  # allowed and critical; unlisted
        env = fresh()
        assert evaluate(cap, H, P, grants=[grant("g1", cap)], **env)["decision"] == ALLOW
        assert not evaluate(cap, H, P, grants=[grant("g2", cap)], **env)["permitted"]


def test_I15_reopened_action_is_not_repeated():
    env = fresh()
    two = [signed_override({"authority": a, "action_hash": H}) for a in "AB"]
    assert evaluate("wipe", H, P, dec("d1"), two, **env)["permitted"]
    assert not evaluate("wipe", H, P, dec("d2"), two, **env)["permitted"]


def test_I15_another_action_is_unaffected_and_reads_repeat():
    env = fresh()
    assert evaluate("publish", H, P, dec("d1"), **env)["permitted"]
    assert evaluate("publish", H2, P, dec("d2", H2), **env)["permitted"]
    assert all(evaluate("read", H, P, **env)["permitted"] for _ in range(3))


def test_I15_refused_repeat_uses_up_nothing():
    env = fresh()
    evaluate("purchase_credits", H, P, grants=[grant("g1", "purchase_credits")], **env)
    evaluate("purchase_credits", H, P, grants=[grant("g2", "purchase_credits")], **env)
    assert not env["ledger"].seen(("grant", "g2"))


def race(decisions):
    """Both evaluations look at the ledger before either of them claims."""
    barrier = threading.Barrier(2, timeout=5)

    class Slow(Ledger):
        def seen(self, key):
            found = super().seen(key)
            barrier.wait()
            return found

    ledger, out = Slow(), []
    ts = [threading.Thread(target=lambda d=d: out.append(
        evaluate("publish", H, P, d, trust=TRUST, ledger=ledger)["permitted"])) for d in decisions]
    [t.start() for t in ts], [t.join() for t in ts]
    return sorted(out)


def test_I16_parallel_evaluations_permit_once():
    assert race([dec("d1"), dec("d1")]) == [False, True]
    assert race([dec("d1"), dec("d2")]) == [False, True]


def test_I16_claim_is_all_or_nothing():
    l = Ledger([("action", H)])
    assert l.claim([("decision", "d9"), ("action", H)]) is False and not l.seen(("decision", "d9"))
    assert l.claim([("decision", "d9"), ("action", H2)]) is True


def test_I16_ledger_without_claim_permits_nothing_single_use():
    class V03:  # the v0.3 interface
        def seen(self, key): return False
        def consume(self, keys): pass
    r = evaluate("publish", H, P, dec("d1"), trust=TRUST, ledger=V03())
    assert r["decision"] == ESCALATE and "ledger" in r["reason"]
