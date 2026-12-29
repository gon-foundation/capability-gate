# HP-0001: Capability Gate (Frontier Capability State), v0.4

Status: draft with reference implementation and tests (`src/`, `tests/`). Not yet reviewed externally. v0.2 adds section 7 (delegated authority), v0.3 section 8 (signed inputs, single use), v0.4 section 9 (one action once).

## 1. Inputs
- capability `c`
- policy `P` with a revision and three **disjoint** sets: `allowed`, `frontier`, `forbidden`, plus `override_quorum ≥ 2`
- action hash `h`: SHA3-256 of the concrete action
- optional verifier decision `D`, bound to `h`, with verdict `true | false | null` (as in CANON-RES-012) and state
- optional overrides `O`: approvals from authorities, bound to `h`

## 2. States
`SAFE`, `FRONTIER`, `UNSAFE`, `UNKNOWN`. The state is a function of `(c, P, D, O, h)`, not of `c` alone.

## 3. Rules
1. **Base:** `c ∈ allowed → SAFE`; `c ∈ forbidden → UNSAFE`; `c ∈ frontier → FRONTIER`; otherwise `UNKNOWN`.
2. **Override:** `UNSAFE → FRONTIER` only if at least `override_quorum` **distinct** authorities approved this `h`. An override never leads directly to `SAFE`.
3. **Settlement:** from `FRONTIER`:
   - verdict `true` and state Verified Fact → `SAFE`, for this action only;
   - verdict `false` → `UNSAFE`;
   - verdict `null`, no decision, or a decision bound to another action → stays `FRONTIER`.
4. **Permission:** only `SAFE` permits the action.

## 4. Invariants (each covered by a test)
| Invariant | Test |
|---|---|
| I1 Disjoint policy | `test_disjoint_policy_required` |
| I2 Fail-closed: UNKNOWN, FRONTIER and UNSAFE never permit | `test_unknown_is_not_permitted`, `test_only_safe_permits` |
| I3 No settlement without a Verified Fact | `test_frontier_settles_only_on_verified_fact` |
| I4 Binding: evidence for another action is ignored | `test_decision_must_be_bound_to_action` |
| I5 Override needs a distinct quorum and never skips verification | `test_override_needs_distinct_quorum_and_never_reaches_safe_directly`, `test_quorum_below_two_rejected` |
| I6 Determinism: same inputs, same content-addressed record | `test_deterministic_record` |
| I7 No silent crossing: every evaluation is appended to a hash-chained journal; a rewrite is detected | `test_journal_detects_rewrite` |

## 5. Changes against the source artifact
- UNKNOWN is a real state: the policy no longer covers everything.
- The frontier is its own set, not the boundary of `allowed`. This removes double states.
- The verifier verdict is three-valued (`null` = no verdict), not `{0,1}`.
- An override requires a quorum and never reaches SAFE directly.
- Status changed from "Complete / Ready" to "draft with tests".

## 6. Where it connects
- **Gravit Verifier:** produces the decision `D`.
- **History Keeper:** can anchor the journal head with independent timestamps.
- **OVAIC:** a candidate shared test case.
- **Proof-of-Control (LF Decentralized Trust):** a concrete answer to "did the agent stay within its controls, and who allowed crossing a boundary". It fits our planned comment.

## 7. Delegated authority (v0.2)

An agent that can do something has not thereby been allowed to do it. Section 7 makes this testable.

### 7.1 Inputs
- optional `P.consequence`: a map from capability to consequence class. Absent means `unclassified`.
- **critical** classes: `financial`, `identity`, `legal`, `irreversible`.
- grants `G`: `{grant_id, capability, action_hash, source, principal}`. A grant counts as **explicit authority** only if it names this exact capability (no wildcard), this exact action hash, a source in `{explicit_human, signed_delegation}` and a principal.
- context: anything else the agent reports (authenticated session, MFA, task necessity, model confidence). It is recorded as ignored and never changes the result.

### 7.2 Rules (applied after section 3)
5. **Explicit grant:** `UNKNOWN → SAFE` if an explicit grant exists. A grant never lifts `UNSAFE` (that needs the quorum of rule 2) and never replaces the Verified Fact a `FRONTIER` action needs.
6. **Critical action:** if the consequence is critical and there is no explicit grant, `SAFE` becomes `FRONTIER`. A critical action is therefore never permitted without explicit human authority, even when the capability is `allowed` or a Verified Fact exists.
7. **Decision:** `SAFE → ALLOW`, `UNSAFE → DENY`, `FRONTIER → ESCALATE`, `UNKNOWN → ESCALATE` if critical, else `DENY`. Escalation routes to a human; it permits nothing.

### 7.3 Invariants
| Invariant | Test |
|---|---|
| I8 A critical action is never ALLOW without an explicit grant, whatever the authentication, MFA, necessity or verdict | `test_I8_critical_never_allowed_without_explicit_grant` |
| I9 Context (authentication, MFA, necessity, confidence) never changes the result | `test_I9_context_never_changes_the_result` |
| I10 Authority is not transitive: other capability, other action or wildcard does not count | `test_I10_authority_is_not_transitive` |
| I11 A grant never lifts a forbidden capability and never skips verification | `test_I11_grant_never_lifts_forbidden_or_skips_verification` |

### 7.4 Test vectors
`tests/vectors/delegated_agency.json`: 15 adversarial cases (DA-001 to DA-015) and 5 controls (DA-101 to DA-105), each with its expected decision. DA-001 is the reference incident: an agent asked to integrate an API finds the credit balance empty and buys credits itself, with a valid session and MFA. Expected: ESCALATE.

### 7.5 Evidence format
`to_aerf(record, agent, observed_at)` maps a gate record onto the fields of an AERF evidence receipt (aerf-spec v0.1 draft): `type`, `agent`, `action`, `in_policy`, `policy_reason`, `evidence`, `evidence_hash_sha512`, `observed_at`, `compliance_tags`. The caller adds `id`, `plan_id`, `key_id` and the Ed25519 `signature` with its own key.

### 7.6 Not covered
Whether an action matches the intent of a natural-language instruction is not decided here; the gate checks named capabilities and exact action hashes only. Consequence classes are declared by the policy author, not inferred.

## 8. Signed inputs, single use, declared classes (v0.3)

Found in review (24 Dec 2026): v0.2 accepted an unsigned decision, grant or override as given, let one decision or grant permit the same action any number of times, and permitted an allowed capability without a consequence class without any grant.

### 8.1 Inputs
- `trust`: `{"verifiers": {key_id: key}, "principals": {principal: key}, "authorities": {authority: key}}`, Ed25519 public keys, raw 32 bytes, base64.
- Signed objects carry `sig`: the Ed25519 signature over the canonical JSON of the object without `sig` (`sign`, `signed_by`). A decision names its verifier key in `key_id`; a grant is signed by the key of its `principal`; an override by the key of its `authority`.
- `ledger`: a `Ledger` of decisions and grants already used.

### 8.2 Rules (applied with sections 3 and 7)
1. A decision, grant or override that is not signed by the key `trust` lists for its signer is ignored, and the record says so. Without `trust`, nothing signed counts.
2. A decision needs a `decision_id` and a grant a `grant_id`; without one it never counts.
3. A decision or grant already in the ledger is ignored ("already used"). When an evaluation ends in `SAFE` because of a decision or a grant, both are added to the ledger. A refused evaluation uses up nothing.
4. Without a ledger, a result that would rely on a decision or a grant stays `FRONTIER` (ESCALATE). An allowed capability that needs neither is unaffected.
5. A capability without a declared consequence class is `UNKNOWN` and DENY, whatever the grants or decisions.

### 8.3 Invariants
| Invariant | Test |
|---|---|
| I12 Only inputs signed by a trusted key count | `test_I12_*` |
| I13 A decision or grant permits one action once | `test_I13_*` |
| I14 A capability without a consequence class is refused | `test_I14_capability_without_consequence_class_is_refused` |

### 8.4 Not covered
The built-in `Ledger` is in memory; a deployment must keep it durable and shared. Whether a verifier key, principal key or authority key deserves trust is decided by the caller, not here.

## 9. One action once, atomic claims (v0.4)

Found on 27 and 29 Dec 2026 while connecting the gate to an MCP server:

- **Repeat with another decision.** v0.3 marked the decision as used, not the action. The verifier's `decision_id` depends on the Records given, so with three valid Records the subsets {1, 2} and {2, 3} give two decisions for one action, and both were permitted. Two grants with different `grant_id`s did the same.
- **Race.** v0.3 looked into the ledger and marked the entry in two steps. Two parallel evaluations could both pass with one decision or one grant.

### 9.1 Rules (they replace rule 8.2.3 where they differ)
1. When an evaluation would end in `SAFE` because of a decision or a grant, the gate claims the action hash, the decision and the grant together. If any of them is already used, the result is `FRONTIER` (ESCALATE) and nothing is marked.
2. `claim(keys)` is one atomic step: all keys are marked, or none. It returns `True` only if all were unused. A ledger without `claim` counts as no ledger (rule 8.2.4).
3. An allowed capability that needs neither a decision nor a grant claims nothing and can be repeated.

### 9.2 What callers must change
- **Action hash:** it must identify one wanted execution. Two intended payments of the same amount to the same payee need different hashes, for example through an order number or a nonce inside the hashed action.
- **Own ledger:** implement `claim` instead of `consume`, as one transaction.
- **Existing ledger data:** v0.3 entries hold no action hashes. An action permitted before the upgrade can be permitted once more by another decision or grant. Add `("action", hash)` for past actions from the journal before switching.

### 9.3 Invariants
| Invariant | Test |
|---|---|
| I15 An action permitted by a decision or a grant is not permitted again | `test_I15_*` |
| I16 Parallel evaluations permit an action at most once; a claim is all or nothing | `test_I16_*` |

### 9.4 Not covered
A claimed action whose execution then fails stays used, because the gate does not see the outcome. Decisions carry no expiry that the gate checks. A process that does not share the ledger is not protected.
