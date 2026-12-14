# Account rule lookup at a committed block

Draft for [IDNI/tau-testnet #42](https://github.com/IDNI/tau-testnet/issues/42). Node baseline `569b09de890dd22011caef4e8d2470eb5d7dce36`, Tau pin `6ea436e8d3113a7d90635b9d06113e5bc506176c`. This document requests design approval. [Acceptance criteria](https://github.com/IDNI/tau-testnet/issues/42#issuecomment-7215223381)

The local implementation uses `--rule-tx` for a bounded comparison of one submission. It captures the actual proposal worker's specification with the prepared commit and stores one registry snapshot per root. The operator-facing contract for the implemented commands is in [developer_cli.md](developer_cli.md#account-rules-and-application-outcomes). This proposal also outlines pagination and independent historical verification for a subsequent reviewed design.

A wallet should be able to ask what happened to a rule transaction and what applies to an account at a specific block. For example, if a shared revision sets two outputs and a later revision displaces only one, the wallet should see which obligation survives and which ceased to be guaranteed. A decision about a particular transfer also depends on the actual inputs and which outputs the node reads.

## Interface

Add `getaccountrules <address> [--at-block <hash>] [--cursor <cursor>]`, using the existing JSON response envelope and address validation. With no block argument, read the tip of the node's selected chain. Return the genesis hash, block hash, height, and state hash in every successful response. A sender and recipient can both query the same hash before comparing their views. Each cursor binds the account, block hash, and ordering position and rechecks canonicality on reuse.

| Response | Source and meaning |
| --- | --- |
| Account policy, guard, and authority levels | Exact bodies or hashes from the per-account clause registry at the named block. Enumerate the account's supported slots using `tau_defs`. An empty registry result requires complete coverage at that block. |
| Shared rule occurrences | Signed submissions by this account, with their apply outcome, formula classification where established, and the supporting obligations or contexts. Separately expose the effective shared specification's digest and bounded access to its exact text for the same block. Other shared rules may affect the account even when their submitter differs. |
| Coverage | Identify available history and any pending or unavailable classification. A fork-only block is reported as noncanonical. A known canonical block whose view has yet to be built returns `VIEW_PENDING` or `VIEW_UNAVAILABLE` with a reason. |

Extend `gettxstatus` with a `rule_outcome` object for a rule transaction recorded in a committed block. Preserve the existing confirmation depth and status field. `rule_outcome` identifies the occurrence, a stable apply status, and a reason class when the node computed one. A proposer-only dropped transaction keeps the existing local dropped-status path. A follower without an occurrence or a locally computed reason reports that coverage explicitly.

## Committed records and replay

1. **Capture provenance where apply already knows it.** Carry the signed author's key, rule unit ordinal, its final apply outcome, and any stable reason alongside `ApplyBlockResult`. Scope occurrence identity to `(block_hash, transaction_index, rule_ordinal)` and include the canonical transaction id for lookup. If a proposing node filters candidates, reconcile by the accepted transaction occurrence in the sealed body before assigning indices. Link accepted shared revisions to their final journal range when the transaction branch merges. An `i12` literal can describe scope, and the signed payload determines who submitted the rule. An accepted offer records the offer reference and the account whose registry slot changed.
2. **Publish a derived record only after canonical commit.** Use the existing prepared execution and SQLite commit row to bind the record to its block, parent, journal sequence and head, engine pin, and representation plan. Record the per-block allocator delta and registry edits from the prepared state. Capture the registry's before/after slot values, with periodic checkpoints for historical reads. Write the derived records and their coverage marker together. A failed write leaves coverage pending and can be rebuilt. Derived lookup state lives in local SQLite, outside the block's state hash. Exported hashes identify the data for comparison between nodes.
3. **Read effective shared text from a verified evaluator.** In a dedicated worker, reconstruct the requested cut with the committed ordered revisions, steps and resets, the recorded representation plan, and the allocator mapping as of that cut. Use the journal's existing link and result checks, and verify the block and commit identifiers before publishing the result. Add a read-only worker operation that reads `itp.current_spec()` and the current revision and time point counters. Store the returned bytes with their engine build and representation identifiers. Compare those bytes with a read from the proposal worker at the same committed cut in native integration tests. For address streams, compare at the same representation and mapping. The engine's stored input history and type commitments are needed for restart fidelity.
4. **Keep a coherent published view across replay.** Readers take one database snapshot of the published head, coverage, and rows. During a rebuild, keep serving the last fully published view, anchored to its block hash. On a successful fork switch, resolve lookups and cursors against the newly selected ancestry. If evidence for that head is pending, report that for the requested block. Backfill older chains by replaying their canonical blocks in a scratch database with the pinned engine, then publish only the records whose anchors still match. Start historical registry checkpoints at a known complete cut and reconstruct earlier coverage through replay.

Reuse `chain_state.committed_view()` and the existing canonical path helpers for selection, `ClauseRegistry` and its commit plan for policy state, `PreparedBlockCommit` and `db.committed_anchor()` for capture, and `WorkerSession` and `tau_journal` for native reconstruction. Reuse the command registration in `app/container.py` and `api_response` for the interface. The wallet and CLI consume the same response.

## Which part of a shared rule remains in force?

Return the apply outcome and effective classification separately. A transaction can apply successfully at one block and later lose all or part of its guarantee. An accepted repeat and an applied revision that changes the effective formula also have distinct outcomes. Preserve the signed occurrences when a governance reset rebuilds from a deduplicated rule list.

Classify obligations using the complete effective formula `E` returned by the engine. Use the pinned `tau.sat()` to check that `E` is satisfiable. For a guard region `G`, a definitive `false` from `tau.valid(E -> always(!G))` establishes that a satisfying trace can reach `G`. Forcing `G` inside `sat()` can instead constrain every input step and gave `false` on one reachable region in the standalone probe below. Check `tau.valid(E -> always(G -> C))` for obligation `C`, and use the same implication with `!C` to test displacement. Use the verdict and diagnostics together. A missing verdict, incompatible representation, unsatisfied premise, or exceeded budget produces an unresolved region. These checks describe the formula's guarantees and possible traces. An observed runtime verdict names its tested input and comes from stepping a disposable evaluator reconstructed to that cut.

For an unconditional conjunction, split only independently checkable conjuncts. For a supported input-only guard, also partition by the predicates of overlapping later revisions, retaining the original guard in every region. Compare the same region at the original applied cut and the requested cut. A region is `retained` when the current formula still entails its obligation. It is `displaced` when the original formula guaranteed it and the current formula entails its negation in that region. A region permitting both values is `unresolved` for displacement because an ordered runtime alternative may still select one of them. The occurrence is `partly_replaced` when the evidence establishes a retained and a displaced part. Report `replaced` only with displacement across every applicable part. Include the surviving and displaced obligations. Equivalent occurrences can satisfy the same obligation without establishing unique causal credit.

The first supported cases are conjunctions of constant assignments and assignments under simple amount or balance guards, with the complete formula still used for each query. For ordered alternatives, return the actual formula result and, when available, a verdict at a specified observed step. Unresolved effect stays visible as such. An absent runtime output is reported as absent. A successful check of a stream unused by the node says nothing about whether a transfer will settle. See the [maintainer's review of overlapping rules and historical views](https://github.com/IDNI/tau-testnet/issues/42) and the [pinned Tau release](https://github.com/IDNI/tau-lang/releases/tag/v0.8.5).

## Cost and acceptance

Propose 32 occurrences and 128 KiB per page, a 200 ms serving deadline including the canonicality check, and one isolated background worker with a queue of eight distinct block requests. Coalesce work for the same block. Bound classification to eight applicable regions per occurrence and cap each native decision at two seconds. Give a background job 60 seconds and 768 MiB, publish progress at verified cuts, and mark a cut unavailable when a single work unit cannot fit the budget. These are starting bounds. Measure wall time, peak RSS, and write cost before fixing them for operators.

An indexed warm lookup reads one bounded page and performs no native work. A cold cut costs replay from the applicable verified starting state plus the bounded classification work. Store one anchor per covered block, deltas for registry and allocator changes, one row per rule occurrence, and deduplicated formula bodies and evidence. Measure warm and cold latency and database growth at 1, 100, and 1,000 rule occurrences on the same node and record which coverage was measured. Include the incremental time on ordinary block commits and cases with a large replay backlog.

| Acceptance case | Evidence required on the pinned engine |
| --- | --- |
| Two assignments followed by replacement of one | Both actual outputs, the surviving conjunct, and the two occurrence receipts through the normal RPC. |
| Two guarded revisions plus a repeat, across activation | Effective text and step outputs on both sides of the guards, with outcomes before and after the reset. Demonstrate a conservative answer when alternatives make attribution ambiguous. |
| Per-account policy and authority changes | Register, replace, and revoke through the normal signed paths. Compare historical values and authority levels with the registry from the same committed cut. |
| Apply outcome | Confirmed and applied, confirmed with an apply refusal where the current chain permits that outcome, and a locally dropped transaction. Compare proposer and follower answers and how each reports missing evidence. |
| Restart, replay, and fork switch | Run a proposer and follower, restart the follower, rebuild in a scratch database, and compare matching block hashes and effective outputs. Poll during rebuild and exercise a cursor whose block leaves the selected chain. |
| Cost and failure | Exercise the page limits, a slow or failed worker, and an interrupted side-record write. Confirm the node still publishes its canonical blocks and accurately reports view coverage. |

## Evidence collected for this draft

The existing-node baseline passed 118 tests and 2 subtests. Three native journal tests skipped because the Python 3.15 bindings were unavailable. This run covered rule RPCs, admission during reorganization, and journal handling.

```sh
./venv/bin/python3 -m pytest -p no:asyncio -q -o addopts='' --capture=fd -rs \
  tests/test_rule_change_rpc.py tests/test_reorg_admission_view.py \
  tests/test_tau_journal.py tests/test_journal_reconstruction_native.py
```

The macOS `v0.8.5` release reported build `a584081`. Its archive matched the published SHA-256. The bundled GMP library failed signature verification, so the standalone probes used the installed ABI-compatible GMP. All 14 predicate checks matched the expected verdicts. Those checks used hand-written effective formulas and exercised the standalone logic operations. Node revision capture, worker reconstruction, and read/write costs remain unmeasured.

| Standalone effective formula | Checked result |
| --- | --- |
| Always `o26 = 3` and `o27 = 9` | Satisfiable. The formula excludes the old `o26 = 7` and still guarantees `o27 = 9`. |
| An amount of 100 or less implies `o26 = 7`, and an amount above 100 implies `o26 = 3` | Both amount regions can occur on a satisfying trace. The old value is guaranteed in the first region and excluded in the second. |
| Always `o26 = 7` or `o26 = 3` | Both values are satisfiable. The formula alone neither guarantees nor excludes `o26 = 7`. |

For example, the following two invocations check guard reachability and displacement with the standalone release.

```sh
E='always (((i1[t]:bv[24] <= {100}:bv[24]) -> (o26[t]:bv[24] = {7}:bv[24])) && ((i1[t]:bv[24] > {100}:bv[24]) -> (o26[t]:bv[24] = {3}:bv[24])))'
tau -e "valid ($E) -> (always (!(i1[t]:bv[24] > {100}:bv[24])))."
tau -e "valid ($E) -> (always ((i1[t]:bv[24] > {100}:bv[24]) -> !(o26[t]:bv[24] = {7}:bv[24])))."
```

The first returns `F`, so an amount above 100 is possible under the formula. The second returns `T`, so that region excludes the old value.

Approval is requested for the block-anchored RPC and receipt contract, the local derived records, and a shared-rule classification that states unresolved cases and provides verified evidence when partial replacement can be established. The RPC, worker read operation, record capture, native integration tests, and operator documentation are implementation milestones after approval.
