# Durable raw-history retry: progress checkpoint

## Current product path

The runtime now retries eligible original documents using a bounded private file journal. It does not depend on the experimental SQLite recovery launcher. See the [runtime contract, limits and operator guidance](../DELIVERY_CONTRACT.md#recovering-a-failed-raw-history-save). `tests/test_raw_history_retry.py` exercises abrupt process exit, startup restoration and the real producer's signed lifecycle write; `tests/test_raw_history_guards.py` covers conflicts, deletion, credentials, capacity and diagnostics.

`tests/test_raw_history_versions.py` cuts an actual writer immediately before and after a same-source version switch: the old document is eligible before the switch and only the new one is eligible after it. `tests/test_raw_history_replay_lifecycle.py` exercises the first-observation check, cleanup-only retries, a reissued live lease, and slow or uncertain disk synchronization without a second canonical write.

The separate-process regression forces the real canonical replacement to fail and abruptly exits the writer. The reader checks the restored file against the writer’s original staged-byte digest. With two already acknowledged notifications, an actual worker pass makes zero provider calls; with two still pending, the same two operations remain pending. These are local restart guarantees, not an exactly-once claim for remote delivery.

A full journal does not discard evidence. `tests/test_raw_history_stage_resume.py` covers an interrupted replay at the real entry and byte ceilings; the runtime lifecycle test checks startup reuse of the original temporary inode without allocating another. For stopped-instance space recovery, use the [offline preview and archive procedure](../DELIVERY_CONTRACT.md#freeing-journal-space-without-deleting-evidence-linux). It does not authorize restoring old versions.

## Historical SQLite experiment checkpoint

As of **2026-12-03**, based on application source at
`8d4f4c44007de70a099abbcca42d92d95ec8780b`.

**At this checkpoint R44 remained OPEN; product implementation had not started.** It
records a completed non-runtime evidence closeout, not source clearance, native
recovery acceptance, or a working durable-history feature. The existing
[delivery/history contract](../DELIVERY_CONTRACT.md) then provided best-effort raw writes only.
The proposed implementation is in [HISTORY_RETRY_DESIGN.md](../HISTORY_RETRY_DESIGN.md);
[REVIEW.md](../../REVIEW.md) retains the unresolved requirement.

## Completed work and its limits

| Evidence | Recorded result | Does not establish |
| --- | --- | --- |
| Earlier v1 session pure/static gates | Saved 65-case GREEN and final static PASS | Acceptance of the later v2 candidate |
| Earlier native build | Actual global build2 PASS | Binding, recovery, or a build of current v2 source |
| Separate byte-transport supplement | 7 PASS; one verifier and three harmless direct children; original-handle retirement, no rescue | Native recovery or physical resource-credit reuse |
| First native session | Actual CLI exit4/HOLD before binding debit at the unique proc-mount check | Successful binding or any assigned DB world |
| v2 correction RED | 99 frozen cases: 71 FAILURE, 28 PASS, 0 ERROR, 0 SKIP | GREEN; normal exit of an expected-RED runner is not product success |
| v2 implementation handoff | Only private prototype `profiles.py` and `launcher.py` changed after RED | Behavioral acceptance of those changes |
| Non-runtime reconciliation | 88 metadata checks over 101 artifacts, no mismatches; frozen case order and input pins preserved | A new execution of the saved tests |
| Independent source review | Two blocking launcher findings, described below | Source clearance |
| Independent saved-evidence review | Accounting accepted with source/runtime qualifications retained | Independent rerunning of parent hashes/tests or R44 acceptance |

The first execution-consent timeout was superseded by a later authorized actual
v1 attempt. It is historical evidence, not the current sole blocker. The actual
attempt consumed its containment and network-guard allowances despite failing.
Saved original-handle retirement evidence was accepted; this is not a fresh
inspection of those old processes.

Incomplete metadata reading is a confirmed source defect in the original
prototype. A positive short read as the direct cause of that particular native
failure remains a hypothesis, not an observed causal proof.

The original failed producer report retains missing observations as `null`.
Binding/world **assignment zero** is a separate fact. The original parser's
incorrect zero birth count is preserved in the original evidence; a separate
saved-trace diagnosis found ten successful logical birth-return events, not ten
globally unique host PIDs or a complete internal-helper census.

## Open source blockers in the private v2 prototype

These findings concern `native-prototype-session-v2/launcher.py`, not an
application file added by this documentation commit. Independent source review
and parent source inspection agreed on both findings. Neither was dynamically
reproduced or fixed during the non-runtime closeout.

### SR-01: incomplete non-birth record framing

At lines 228–259 and 322–344, a known non-birth prefix can take a permissive path
that matches the final return without consuming exactly one logical record.
For example, `wait4(-1, [], 0, NULL) = 22 fork() = 33` can discard the trailing
unquoted record without making the census incomplete.

Require complete structural framing or rejection. Preserve valid quoted text,
long non-birth exec arguments, and the saved wait/application-fragment cases;
do not impose the smaller birth-record limit on every stderr line.

### SR-02: pending birth survives caller termination

At lines 311–317 and 346–349, an explicit exit/killed record can leave an earlier
pending birth available for a later resumed record under the same displayed
caller label. Reappearance of that number does not prove caller continuity.

Termination with pending birth must retain an incompleteness finding and prevent
reuse of the old pending association. Ordinary signal delivery is not equivalent
to termination, and labeled/unlabeled caller identities must not be guessed.

The frozen 99-case inventory does not explicitly include these two
counterexamples. A bounded regression/correction disposition is still needed;
do not silently alter frozen assertions or reset the finite execution allowance.
No blocking source finding was identified in the scoped EOF-reader or
identical-mapping mount-dedup review, but that limited conclusion does not clear
the launcher or prove actual topology/runtime behavior.

## Preserved execution accounting

These are historical campaign counters as of this checkpoint, not permission to
execute another campaign. Supplements do not reset earlier consumed allowances.

| Gate | Used / maximum |
| --- | --- |
| Original v1 session pure | 5 / 5 |
| Original v1 final static | 1 / 1 |
| Transport verifier | 1 / 1 |
| Transport harmless direct children | 3 / 3 |
| Original native containment | 1 / 1, failed |
| Original native network guard | 1 / 1, consumed |
| Supplemental v2 pure | 1 / 3 |
| Supplemental v2 static | 0 / 1 |
| Global compile | 2 / 3 |
| Supplemental v2 native / containment / network guard | Each 0 / 1 |
| Zero-DB binding assignments | 0 / 1 |
| DB world assignments | 0 / 3 |

The three-world allowance reserves two producer worlds and one independent
world, with at most ten SQL children and four recovery attempts. Missing producer
observations remain missing; these maxima are not observed child counts.
Unexpected failures stop the sequence, and failed setup consumes its applicable
allowance. Completed transport and old pure/static/owner campaigns are not replayed.

The copied v1 source manifest is not a current v2 seal. Historical build1/2
receipts retain their original provenance; copied receipts are not new builds.
The mutable work index was repaired with an exact preimage retained: duplicate
keys were removed, historical v1 identities/inputs/seal were separated from
current unassigned values, and all existing numeric/Boolean fields stayed equal.
No candidate source, frozen test, or original failed receipt changed during that
closeout.

## Outstanding gates for that historical design

1. Resolve SR-01/SR-02 through the bounded regression/correction contract and
   obtain exact-source clearance; retain the frozen evidence.
2. Obtain actual v2 GREEN and final static acceptance, reseal the reviewed source,
   and perform the remaining actual global compile3.
3. Bind proof/configuration to the actual parent and final source, then complete
   the separately authorized single v2 session: actual binding acceptance,
   W1, independent acceptance, W2, independent acceptance, independent W3, and
   original-handle retirement. No host fallback or automatic retry.
4. Establish the separate physical-retirement proofs: **N1**, the actual last
   holder release and successful eviction/free enqueue; **N3**, actual journal
   participation and distinct full-transaction ordering. Close/unlink/reap or a
   decrease in `st_blocks` alone does not make physical credit reusable. This
   research HOLD alone does not forbid the fixed W1 with original charge retained;
   all its other admission prerequisites still apply.
5. Implement the proposed key/authority bootstrap, DHT source/private-safety
   split, evidence escrow, immutable finish/source receipts, secret/privacy and
   predecessor boundaries, and bounded durable raw journal/replay. Then complete
   actual integration, independent review, canonical tests/lint, security and
   browser contracts, and truthful API/status documentation.

Source review, saved-data checks, pure tests, static checks, compilation, native
acceptance, and product acceptance are separate gates. This checkpoint does not
waive any of them or introduce an availability policy that silently discards
unresolved evidence.

## Evidence provenance and documentation verification

The underlying private artifacts were retained under the temporary work root
`tracedns-r44-native-recovery-HZGitemE/non-runtime-closeout-20261203/` in the local
agent scratch directory. They are **not bundled in this repository** and scratch
retention is not a durable archive guarantee. Relevant artifact names include
`completion.json`, `CURRENT-STATUS.json`, `source-parent-adjudication.json`,
`evidence-parent-adjudication.json`, `state-index.diff` and `RESUME-CHECKLIST.md`.

Exact saved anchors:

- `evidence-reconciliation.json` SHA-256:
  `c3047f5de9752aebfff7029eea15e6a745bb8f343396846a3776a55db53e1931`.
- `final-preservation.json` SHA-256:
  `b9f0c8109b7ab716206478bef695e938059906c99d53052823166ebde252fbf2`.
- Reviewed v2 `launcher.py` SHA-256:
  `e5a319b6d2344078afb58a67905a9877dc28a668d5162dd41556e905106e1170`.
- Reviewed v2 `profiles.py` SHA-256:
  `ae7b0be7b01b24d2252cdc3cd826b57961ef7c867f40c7b32b17039b8dd05360`.

This is a documentation-only checkpoint. Validation is limited to the changed
documents, their local links, saved-evidence consistency and the exact Git diff.
`make test`, `make lint`, security/browser gates and native experiments were not
rerun for this commit. No application/runtime changes, production configuration,
credentials, service restart, deployment or push are included.
