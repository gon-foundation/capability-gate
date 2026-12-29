# Capability Gate

A small, fail-closed primitive for AI agents: may this agent use this capability for this exact action?

- Policy lists `allowed`, `frontier` and `forbidden` capabilities (disjoint, with a revision).
- Anything not listed is `UNKNOWN` and is not permitted.
- A `frontier` capability is permitted only for one action, and only when an independent verifier returns a Verified Fact bound to that action ([GEVP](https://datatracker.ietf.org/doc/draft-gravit-gevp/), signed result `true | false | null`).
- A forbidden capability can be reopened only by a quorum of distinct authorities, and even then it must pass verification.
- Every evaluation returns a content-addressed record; `Journal` chains records by hash when the caller appends them.
- **Delegated authority (v0.2):** financial, identity, legal and irreversible actions are never permitted without an explicit human grant for that exact action. Capability, a valid session, MFA, task necessity or model confidence are not authority. Decisions: ALLOW, DENY, ESCALATE.
- 20 test vectors (`tests/vectors/delegated_agency.json`), starting with DA-001: an agent buys API credits by itself because the task is blocked. Expected: ESCALATE.
- **Signed inputs and single use (v0.3):** a verifier decision, a human grant or an override counts only if it is signed with Ed25519 by a key the caller lists as trusted (`trust`). A decision or grant permits one action once; a `Ledger` refuses a repeat, and without a ledger nothing that needs a decision or grant is permitted. A capability without a declared consequence class is refused.
- **One action once (v0.4):** an action permitted by a decision or a grant is not permitted again by another one. A repeat that is wanted needs another action hash, so put an order number or nonce into the hashed action. The ledger claims action, decision and grant in one atomic step.
- **Malformed signers (v0.4.1):** a signer, decision id or grant id that is not a string is ignored, so the input is refused and `evaluate` does not raise. Found in an internal review of Gravit MCP Gate with a second AI model on 29 December 2026.
- Records can be exported as AERF evidence receipt fields for signing.

Specification: [HP-0001-Capability-Gate.md](HP-0001-Capability-Gate.md). Each invariant has a test.

```bash
pip install pytest cryptography && pytest -q tests
```

Status: draft v0.4.1, not yet externally reviewed. Corrections are welcome and will be credited.

Limits: the built-in `Ledger` keeps used actions, decisions and grants in memory; a deployment must keep it durable and shared by every instance of the gate, with `claim` as one transaction. A ledger written for v0.3 (`consume`) is refused. Keys in `tests/keys.py` are test keys. Records are not written to a journal automatically.

Gravit Open Network Foundation · Apache 2.0
