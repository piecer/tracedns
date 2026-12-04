# Durable raw-history retry: design and open recovery gate

Status: **historical SQLite design, not the active file-recovery implementation**. For the operator contract, see [Recovering a failed raw history save](DELIVERY_CONTRACT.md#recovering-a-failed-raw-history-save). The experimental prerequisites and HOLD findings below apply to the SQLite design, not to the file journal.

This records one authorized source-only reorganization of four DHT composition
findings and one SQLite recovery prerequisite. It is not a migration, a new
runtime capability, a passing execution campaign, or permission to deploy.
At the time, [DELIVERY_CONTRACT.md](DELIVERY_CONTRACT.md) specified best-effort writes only and [REVIEW.md](../REVIEW.md) tracked the open product requirement. The ENS normalization and owned-generator fixes are separate,
already-verified changes, not evidence that this feature works.

## Disposition of the five findings

| Finding | Proposed disposition | Acceptance still required |
|---|---|---|
| R44-L2-01: healthy same-key peer blocks another target | Separate own public source from shared private safety; retain a usable fresh-lookup path | Real two-label signed sequence and rollback regressions |
| R44-L2-02: bootstrap needs a not-yet-owned key | Keyless seed, one established ledger owner, then keyed descriptor | New/reopen/unavailable/bootstrap-failure integration |
| R44-L2-03: cleanup can unlink unpreserved raw evidence | Guard every early unlink; bounded escrow before retirement cleanup | Deletion/re-add, unavailable storage and restart compatibility |
| R44-L2-04: finish proof is lost between consumers | Immutable source receipt carried through every write and replay path | Exact receipt, uncertainty, lifecycle and restart tests |
| C3_FULL_POLICY_BEFORE_FIRST_RECOVERY_WRITE | **HOLD**; no supported automatic-recovery mechanism selected | Genuine pre-recovery enforcement and a newly authorized finite experiment |

The first four are proposed contracts, not demonstrated product fixes. The fifth
is deliberately not marked resolved by refusing to implement the feature. All
new DTOs, methods, tables and headers below are proposed; no such API should be
assumed present in the current source. Internal blocker reasons do not extend
the public health schema: future public projection must retain its existing
`history_persistence` reason rather than expose the internal C3 identifier.

## Retained R44 policy

Recovery would cover only original `meta/events/current` documents whose journal
commit is confirmed. Delivery admission and this optional journal are not one
transaction. A crash between them has no invented raw-history guarantee.

Observation and ordinary canonical-history attempts continue when optional
journaling is full, unavailable or privacy-refused. Retry must never replay
notifications, grant fresh-observation status, restore a revoked incarnation or
overwrite newer source. Keep admitted original rows immutable and bounded; do
not evict them to admit newer work. An older document not fully covered by a
newer durable file remains retained evidence, not falsely acknowledged as saved.

Configured-credential checks cover every new nonopaque history string, including
names and metadata, before SQL or staging. Prepared approval is tied to an
immutable privacy generation and rechecked through commit. Exact predecessor
identity/absence proof is durable before any dependent row and never recaptured
from a replacement after restart. These are the previously reviewed S1/S2/L1
design obligations, not implemented controls or universal secret detection.

This design promises neither an infinite archive nor power-loss/coordinated
backup-rollback protection. It retains original deadlines, physical ownership,
resource limits, finite failure accounting and all unexecuted integration gates.

## DHT source and safety design

### Source boundary and retained contracts

Runtime unlinks before retirement (`monitor/repository.py:177–193`) and constructs delivery after raw cleanup (`dns_monitor.py:263–280`). Key access requires later notification readiness; finish is Boolean/name-keyed (`monitor/delivery_store.py:249–356,443–446`).

Freeze ENS/engine bytes. No new DHT store/worker/broker, credential/config token or ENS migration. S1/S2 retain all-string/name pre-SQL privacy, effective JSON/INI selection before enrollment and generation equality through COMMIT. L1 retains durable exact predecessor size/hash/header-or-absence before snapshots, no recapture. History/notification readiness cannot gate valid DHT. Witnessed unrelated revisions preserve owners; delete/re-add/projection change/gap rotates. Key/name/cursor equality is not ownership; no-delivery helpers stay separate.

### Shared schema and bounds

Proposed mandatory APIs; no getattr fallback. IDs/digests: lowercase hex32/hex64. Non-Boolean nonnegative int64 counters, revisions ≤9007199254740991; no wrap/unknown fields. Encoding: compact ASCII JSON, positional arrays, sorted object keys.

`B=[1,epoch,incarnation,projection,revision,scope,session_id]` ≤256 bytes; scope durable/session, session_id null only for durable. Existing delivery key supplies separate HMAC domains for exact-name target_id, canonical-public-key key_id, repository definition/provider/decoder projection and source-proof seals. New persisted authority/index fields are opaque, never raw config/credentials.

Legacy `dht_state(target,data,pending,bytes)` remains exact; add evidence_id/target_id/key_id/charge, no owner backfill. New tables in existing ledger:
- `dht_authority(target_id,incarnation,projection,key_id,revision,scope,session_id,checkpoint_id,charge)`; current owners, no evidence cascade.
- `dht_checkpoint(evidence_id,target_id,key_id,custody,body,pending,pending_finish,proof_tail,import_file_sha256,import_checkpoint_sha256,charge)`. Live custody=B; body=`{source:Checkpoint|null,safety:Checkpoint}`, Checkpoint=`{state,confirmed_at}`. Safety last_confirmed=null, confirmed_at=0. Import body=original Checkpoint, custody/proof/pending null and both import hashes nonnull. Retired slots cannot be reused by name.
- Control group ≤1024 bytes: schema, witnessed revision/scope/session, generation, row/byte counters, migration_operation. Reuse existing epoch/last_transaction/single unresolved owner.

`proof_tail=[finish_operation,positive_operation,source_hash,record_hash,seal]`; do not duplicate B/IDs in row metadata. Five secondary indexes: target/evidence and key/evidence on legacy/checkpoint, unique import target/file/checkpoint hashes. Atomic migration with exact schema/control/UUID readback; no partial-schema adoption.

**DHT aggregate 4096 rows/4 MiB**, including legacy/current/retired/import/registry/control. Charge body + exact encoded metadata + legacy name bytes + 512-byte row/index reservation. Metadata ≤1024/row, receipt ≤640 within it; combined live source+safety body ≤65536 bytes. Existing delivery cap **16384 pages**; FULL refuses without eviction. Index reservations are not physical-fit proof.

Indexed target UNION key scans: deduplicate IDs, four headers/page, one body, ≤4096 rows/4 MiB counting failures. Two existing DHT slots (also direct-owned callers), three 64-KiB buffers each: 393216 bytes plus bounded/measured object overhead. Raw shares slots; no queued bodies, internal retry or renewed deadline.

History **16/17/33/39 MiB** main/rollback/combined/total; 128 snapshots/8-MiB bodies/1-MiB each; registry 4096 rows/4-MiB metadata; snapshot metadata 2048/row,262144 aggregate. Both private headers share **1024 bytes**; five stages unchanged, receipt charged as metadata. All original retention/privacy/lifecycle budgets remain.

### L2-02 — keyless seed, then one established store

1. New `ConfigService.dht_seed(effective_configuration,startup_mode)` returns frozen `(mode,revision,session_id,image_digest,entries,reason)` from strict bounded disk/effective comparison. Entries=`(storage_name,public_key,projection_input)`, unkeyed; ≤4096/4 MiB, shared input ≤8 MiB, no per-target provider copies. Durable requires exact disk authority; session only deliberate pathless/CLI override, fresh process UUID; failed expected disk authority is unavailable, never session/zero. Reasons none/configuration_unavailable/capacity; no SQL/adapters.
2. Install deferred raw guard before repository startup; withhold DHT source before restore_current_results. ConfigStore cleanup cannot bypass it.
3. `DeliveryRuntime(...,dht_seed=seed,selected_alerts=...)` initializes cleanup fields and constructs exactly one DeliveryStore with existing renderer. Store owns key/connection/flock. `_storage_identity_valid` requires validated epoch/key/sentinel/native closure, never provisional random control defaults.
4. `store.bind_dht_seed(seed)` captures established key/epoch, computes bounded HMACs outside locks, rechecks identity, returns `(mode,epoch,revision,session_id,projection_map,reason)`; map=target_id→(key_id,projection). No existing binding_key/_ready dependency. Failed store/migration yields unavailable. Registry commits before tickets; reopen preserves or gap-rotates; session restart retains safety only.
5. Config→repository: attach guard endpoint, reconcile authority/raw custody, restore proven DHT, then eligible history overlay/barrier, notification bootstrap, runtime attachment, lookup/HTTP/workers. Recheck seed image/revision before authority publication. Notification failure cannot revoke DHT readiness. Existing maintenance retries with same store/fresh seed before notification bootstrap.

Open failure releases acquired resources. Constructor failure detaches endpoint, leaves guard deferred, closes its idle store once without clean-success claim. Main cleanup covers acquisition; workers start later. Track successful Thread.start; never join unstarted thread. False stop retains live store/flock; shared three-second shutdown unchanged. Missing-seed compatibility grants no owned authority. History unavailable cannot veto these steps.

### L2-01 — own source versus shared safety

`load_dht_checkpoint(target_id,purpose)` returns `(status,generation,authority,evidence_id,custody,source,safety,source_proof,pending,pending_finish,row_digest)`. Status available/unavailable/invalid; purpose startup_restore/before_fetch. Known pending restores prior finalized own source at startup, never permits fetch. Global unknown forbids both; legacy/retired/import cannot restore source.

Compare proven own raw/live state with its finalized source: lower sequence/missing same-sequence variants fences rollback, retaining both (`monitor/dht_support.py:29–46`). A's checkpoint is not B's source. Separately reverify requested-key retained/source/private safety, merge maximum sequence and two deterministic distinct value variants, last_confirmed=null; retain original rows. Other keys supply no high-water. Matching pending/corruption/unknown/unescrowed custody fences its domain.

`repository.begin_dht(lease,version,deadline,eligible)` verifies outside locks, then config→repository→store CASes authority, lease/version, own row digest, no matching pending and scan generation. Commit monotonic safety/token/**preallocated finish_operation**, leaving source/proof untouched. Frozen result: `DHTAttempt(token,finish_operation,evidence_id,B,target_id,key_id,candidate_version,deadline,base_digest,safety_bytes,source_bytes,prior_source_proof)`. Unknown begin returns no ticket; provider owns it through physical retirement.

Competing same-key/target begin/import checks pending; import defers. Retirement changes authority, not evidence. Unrelated-key/notification mutations do not invalidate a begun ticket: finish checks exact own token/base/current incarnation, not global generation; revocation still forbids finish.

A/B healthy7→A commits8/callback retires: B keeps source7/incarnation, begins with private safety8; empty/stale7 keeps both, fresh8/9 advances B. No reset/history repair. Shared conflict8 vetoes fresh8 but permits fetch9. B own proven raw8/ledger7 remains rollback-fenced.

### L2-04 — immutable receipt through every sink

Collector's first reconciliation is insufficient. New `dht_support.reduce_owned_dht` consumes attempt plus actual Collected.dht_observation. Engine owns one private reduction holder through finally, never public meta.

Public-source validator **`dht_support.validate_fresh_public_record(domain,attempt,observation,reduction,candidate_snapshot,attempt_ts)`** uses unchanged public `dht_query.reconcile_dht` against ticket safety outside locks. Positive result needs exact `(key,seq,signature,value_hex)` membership in **this fetch**; candidate must equal `record_snapshot(domain,reverified_fresh_record,attempt_ts)`, including addresses/options/provenance. Source.last_confirmed/timestamp must match. Empty lookup and peer-provenance substitution fail.

Also reconcile proven own source with this fetch only. Aggregate safety veto retains prior last_confirmed/timestamp but preserves verified own high-water/conflict, never peer-only variants. Revalidate own state. Unbound nonpositive outcome has source=null. Freeze source/safety bytes, fresh evidence/null, prior proof, status, attempt identity and candidate-projection hash into `ValidatedDHTFinalization`; accept only exact frozen projection, lease/version, original eligibility/current authority. Invalid proof causes no finish/publication.

`store.finish_dht(attempt,validated,cancelled)` returns `(outcome,operation,source_proof)`, outcome committed/refused/uncertain, not Boolean. Exact token/base/custody CAS atomically updates source+safety, clears pending/pending_finish and stores proof/operation. Positive finish sets positive_operation=finish_operation; proven failure carries authenticated prior positive_operation/last-good. Unbound failure has no proof. Every committed finish with source emits:

`SourceProof=[1,B,target_id,key_id,finish_operation,positive_operation,SHA256(source_Checkpoint),SHA256(last_confirmed_evidence),seal]`.

Seal=HMAC-SHA256(existing binding key, domain `dht/source-proof/v1` + canonical preceding fields). Candidate is transaction-private, persisted with checkpoint and released only after confirmed COMMIT/exact readback. B/IDs+proof_tail reconstruct exact bytes; no new table/key/log. Old receipt authenticates its own source after mutable slot replacement; current registry still denies retired/gap/session resurrection. This is local commit custody, not remote signature or backup-rollback protection.

Handoffs:
- Lookup ProviderWork.dht_token/direct engine carries attempt; private holder supplies validated finalization to accept_observation. Keep Boolean acceptance, add required initially empty output cell `PublicationCustody` holding exact committed receipt. Order finish→delivery→optional history→source, with eligibility rechecks. Install private target custody atomically with source/version, never public dictionaries.
- History prepares candidate before finish with empty proof. **After finish, before INSERT**, seal immutable columns `dht_source_proof` (exact receipt/null) and `dht_source_hash`, charged/included in metadata digest. No promised-later proof row. S1/S2 checks remain; journal refusal cannot withhold ordinary receipt/write.
- `_persist_admitted(...,publication_custody=...)` passes receipt to `persist_history_entry(...,ownership=...)`, emitting `_dht_owner` beside `_history_retry`. `commit_history` checks authority, source/proof hash, publication version and raw fence; works without retry history.
- `observation_candidate` adds frozen custody to its internal DTO. `_owned_lifecycle` copies exact receipt under version CAS, with no signed-state/current/confirmed_at change, finish or latest-row lookup. Missing/mismatched source custody refuses replace; unbound failure metadata writes only after raw preservation.
- Loader `ownership_out` exposes typed receipt/file identity privately; public meta/events/current remain unchanged. Startup checks seal/hash/signatures and current incarnation/projection/revision lineage/session; rebuild current from signed last_confirmed, never stored IPs; install custody before mutation. Replay uses immutable row receipt **and L1 predecessor**, never latest checkpoint; newer-state gates refuse/retain, never rewrite proof. Restoration advances data-only repository/history barrier before mutation; unavailable history cannot veto.

Uncertain begin/finish exposes no receipt/source/history admission. One unresolved slot holds operation, before/after row/generation digests, expected receipt digest; no body queue or newer writer marker. Native closure + independent exact readback proves commit or exact prior rollback. Committed finish can restore without delivery replay; rollback retains pending. Restart uses committed receipt or pending, not Boolean/absence inference. Post-commit stop forbids late effects, preserves evidence.

`repository.abort_dht(attempt,proof)` requires exact epoch/custody/token/base and owned proof not_started or actual cancelled+empty acknowledgement; retired cleanup cannot affect replacement. Exception/deadline/revocation/missing reduction/uncertain acquired evidence retains pending, never blanket abort on acceptance=False. Completed no-record/stale/conflict/signed-invalid outcomes finalize bounded safety; only fresh valid record grants new source. Valid signed zero-address DNS is fresh empty; records[] is not. Zero-byte signed value remains invalid (`dht_query.py:205–206`).

### L2-03 — pre-unlink custody, including retired raw files

Guard precedes constructor retry_cleanup. Discover candidates by former definition, canonical DHT suffix, private header or DHT state/current; names/keys are hints, not authority. Recognized non-DHT cleanup stays unchanged; ambiguous DHT-shaped/unreadable/malformed files are protected. No archive.

New `history_manager.capture_dht_evidence(file)` streams full-file SHA-256 and signed state/current/header extraction from stable regular nonsymlink file ≤1049600 bytes, outside locks. Discard event tokens, depth/nodes ≤32/32768. Extracted Checkpoint ≤64 KiB: absent state with signed current is reverified into safety state; mismatching state/current last-confirmed refuses. Preserve signed facts/timestamps. Recheck identity/digest-bound custody under forward coordination before import/unlink/replace; no scan/crypto under state_lock.

`store.import_dht_evidence(target_id,key_id,checkpoint_bytes,file_sha256,checkpoint_sha256,expected_generation,operation)` stores immutable NULL-custody evidence even for **unconfigured retired files**. Reverify actual key; dedupe exact import tuple plus body/key equality. Existing retained checkpoint acknowledges custody only by exact signed-variant/last-confirmed containment, never higher-sequence inference. Import grants no source binding.

All constructor/config/snapshot unlink paths consult `prepare_raw_cleanup(name,retired_identity)`. `_configure_state` only withdraws source/adds pending under state_lock. Snapshot consumes a prepared exact permit or defers, no scan/SQL. Bounded preparation runs outside locks at startup, after shared config/DHT authority publication, and in existing delivery maintenance: four inspections/pass, no new worker. Census includes loader-skipped orphans, ≤4096 DHT candidates/4-MiB charge. Incomplete/overflow census preserves originals and refuses new DHT file-producing admission until reconciled; no accumulating new raw spool. Preexisting overflow is not falsely counted as admitted bounded storage.

Confirm registry retirement or exact authority absence after gap reconciliation; escrow; recheck file/retirement; unlink and directory-fsync. **pending_cleanup clears only after definite absence/unlink completion plus confirmed retirement**. FULL/unavailable/uncertain import/unlink retains file/pending. Crash after escrow: reverify/dedupe then unlink; after unlink: absence+retained evidence/authority discharges. Re-add rejects while pending, then receives new incarnation. Same-key evidence remains indexed/charged; retained pending still fences fetch after file cleanup. Still-configured projection changes and metadata-only writes use identical pre-replace escrow, not unlink.

**Behavior change disclosed:** deletion still commits/withdraws source; DHT storage/capacity failure can now keep existing pending-cleanup/re-add gating closed at startup where early unlink cleared it. This tightens cleanup within that gate, not an extra post-cleanup re-add ban, history gate, reset or unlimited archive. This consequence requires explicit design acceptance, not silent general deletion-policy expansion; recognized non-DHT behavior stays unchanged.

### Future acceptance (not executed)

Real main/config/repository/lookup/engine/store and signed fixtures; fake transport/clock/barriers/faults only. Use real revisions (`tests/dht_state_helpers.py:49–67`) and retain stop/deadline tests.

D01: A/B7→A8→B empty/stale7/fresh8/9; own rollback. D02: new/reopen, notification/history unavailable, session/disk/constructor failure. D03: pre-import delete/key-change, unavailable/orphan/snapshot/config-gap cleanup, re-add/non-DHT controls. D04: finish→failed file→exit→latest-slot overwrite→immutable replay; lifecycle/history-disabled/tampered-proof controls. D05–07: legacy7→empty/stale6/conflict7/invalid-DNS8/valid9, same-value fresh7, signed empty DNS versus no/zero-byte record, acknowledged/unacknowledged cancellation/late stop. D08–10: pre/post-COMMIT/readback/restart, pending startup/fetch, exact caps/races, S1/S2 privacy race, L1 predecessor, no leaks.

Implementation review and all execution gates remain pending. SQLite recovery is still HOLD.

## Fifth blocker: SQLite policy before recovery — HOLD

**Disposition:** `C3_FULL_POLICY_BEFORE_FIRST_RECOVERY_WRITE` remains HOLD: no full-policy automatic-recovery boundary is established through selected stdlib `sqlite3`, single-owner, no-new-service design. Choose pre-open **refusal**, not successful process-exit recovery or universal impossibility. R44 remains blocked.

### Contract and saved failure

Keep pages=4096 bytes, max_page_count=4096, journal_mode=DELETE, synchronous=FULL, foreign_keys=ON, temp_store=MEMORY, mmap_size=0, cache_size=-2048, busy_timeout=25ms, cache_spill=OFF. All selected policy must be installed **and verified before the first native recovery write**, on every recovery connection. Caps remain: main **16MiB/16777216 bytes**, active rollback **17MiB/17825792**, simultaneous pair **33MiB/34603008**, whole new spool **39MiB/40894464**. Preflight sizes and later validation are not enforced write quotas.

Saved C3 records 4096 successful main recovery write calls inside `PRAGMA max_page_count=4096`, before its return, at completed-setting mask1: only page_size verified; required mask1023. This is not an internal-flags dump. Same-runtime **post-recovery** EXPLAIN follows `Init(0) -> Transaction(4) -> Goto(5) -> MaxPgcnt(1)`: explanatory compiled control flow, not a live recovery opcode trace. No SQL trace callback caused recovery.

Upstream3.37.2 `pragma.c:618-635` requests schema verification; `vdbe.c:3658-3682,8018-8030` connects Transaction to BtreeBeginTrans and MaxPgcnt to BtreeMaxPageCount.[1][2]

`btree.c:3093-3103` enters PagerSharedLock; `pager.c:5189-5292` performs hot-journal playback there.[3][4] These explain the observation, but are not the exact distro source ending `d5dalt1`. Reordering independent PRAGMAs does not move MaxPgcnt before its own Transaction.

Saved-evidence anchor: `tracedns-r44-continuation-DTDfJ2mq/independent-sqlite-review/report.json`, SHA256 `df203e4d2a4b3681fb7093e68eae10f0112a8c10201cb1d04a68cd2393da722e`, plus `verification.json` and `final-adjudication.json`. Raw anchors: `sqlite-prerequisite/campaign.py:193-217,439-471`, `io_probe.c:29-95`, `C3/recovery-rw.json`, `C3/recovery-rw-native.jsonl`.

C1 truthful FULL refusal/selected maintenance and C2 actual4096 before-images remain PASS_LOCAL. C3 exact old-state recovery is PASS_LOCAL separately from ordering. No guaranteed insertion after deletion is an accepted limitation, not another blocker. Whole-spool39MiB and real-schema/memory/VM acceptance remain later unexecuted product gates.

### Exact refusal boundary (specified, not implemented)

Before constructing any optional R44 spool/store or calling sqlite3.connect:

1. Every R44 bootstrap, enrollment/admission, overlay/replay, reopen/recovery, maintenance and diagnostic-readback returns `state=HOLD`, `reason=C3_FULL_POLICY_BEFORE_FIRST_RECOVERY_WRITE`, `admitted=false`, `durable=false`, `replayed=false` (proposed internal semantics, not existing API). No setting/clean-file bypass or restart retry.
2. Acquire/inspect **no R44 spool files**: no mkdir/lockfile, scan, SQLite open (rw/ro/memory), query, backup, repair, migration, rename, truncate, unlink, chmod or replacement. Refuse absent/clean/hot/corrupt/oversized/inaccessible/identity-unknown paths alike. No custody means no cleanup authority. Preserve main/journal/staging/ownership files; never replace them with an empty store.
3. Preserve ordinary observation, best-effort JSON history, delivery and signed-checkpoint safety; do not gate them on R44 or reopen their stores here. Source anchors: `dns_monitor.py:main`, `monitor/engine.py:_persist_admitted`, `history_manager.py:persist_history_entry`. Preserve saved/failed/uncertain outcomes; promise no new durability/replay or unbounded memory retry backlog.
4. Future diagnostics expose only the fixed reason, not paths/payloads/raw errors. Diagnostic failure cannot open storage, clear HOLD/history-storage errors, report success or mask an existing primary exception. No R44 handles need closing.

Non-acquisition avoids check/open races and preserves files from this feature, not unrelated writers. Product code remains unchanged.

### Alternatives: not adopted

Documented connect options supply no full-policy pre-recovery installer. Runtime setlimit has no page-count category; authorizer/progress/trace callbacks are SQL/VM facilities, not documented recovery-write quotas.[5][6] Current docs describe API scope, not the exact saved executable.

Read-only access is refusal, not writable recovery: C3 returned SQLITE_READONLY_ROLLBACK(776), consistent with the pager branch.[4] SQLite rolls back a hot journal before reading database contents.[7] Later PRAGMA/integrity checks cannot prove prior enforcement. `journal_size_limit` concerns retained journal size after transactions/checkpoints, not an active rollback quota, and remains forbidden.[8]

Allowed now: design and saved-byte/source review only. **No recovery protocol is selected.** Any future proposal needs exclusive custody through mutation; anchored main/rollback identity, origin/integrity; header/page/sector/record geometry; enforced bounds on writes/truncates/auxiliary files and simultaneously retained bytes; full policy before mutation; primary-error/partial-recovery outcomes preserving unresolved evidence. Sizes/checksums/post-hoc checks alone are insufficient.

WAL, ATTACH/VACUUM/savepoints, native/custom VFS, custom SQLite builds, OS quota/sandbox or helper services are out-of-contract research requiring a future decision, not solutions. No process-global limits affecting caller files, universal OS-I/O bound or weaker recovery policy is adopted.

### Acceptance still required — all UNEXECUTED here

- **R1/refusal:** absent, clean, hot, malformed, oversized, permission-denied and replaced/symlink fixtures; exercise every entry above. Require identical HOLD, zero R44 file acquisition/mutation/SQLite opens, no enrollment/ACK/replay, exact retained names/bytes, and no retry/backlog across repeated calls/restarts.
- **R2/composition:** real monitor with fake outbound transports; ordinary observation/JSON-history/delivery results unchanged under HOLD, including JSON-save failure/uncertainty. Inject diagnostic failure; retain refusal and original primary exception without spool cleanup.
- **R3/recovery release gate:** only after a concrete protocol and new finite allowance are approved, bind actual interpreter/library/source; kill the writer at the genuine first-main-write barrier with4096 verified before-images; independently instrument recovery. Require full selected policy installed/verified before first native write, unchanged16/17/33MiB envelopes, exact old bytes/semantics, independent readback and handle retirement. Refusal is **not PASS**. Later values or EXPLAIN alone cannot pass.
- **R4/failure/product:** future recovery must handle malformed/truncated journal, wrong identity/geometry, replacement during custody, I/O failure and recovery interruption without false success or destruction of unresolved evidence. Separately require real schema, complete39MiB spool, frozen memory/VM budgets and actual replay integration. No implementation/measurement is supplied here.

Old6/6 and continuation3/3 scenarios are exhausted. New SQLite connections/worlds, native experiments and product imports/executions: **0**. This closes the disposition question, **not the fifth blocker or R44**.

Sources:
[1] https://raw.githubusercontent.com/sqlite/sqlite/version-3.37.2/src/pragma.c
[2] https://raw.githubusercontent.com/sqlite/sqlite/version-3.37.2/src/vdbe.c
[3] https://raw.githubusercontent.com/sqlite/sqlite/version-3.37.2/src/btree.c
[4] https://raw.githubusercontent.com/sqlite/sqlite/version-3.37.2/src/pager.c
[5] https://docs.python.org/3.12/library/sqlite3.html
[6] https://www.sqlite.org/c3ref/c_limit_attached.html
[7] https://www.sqlite.org/lockingv3.html
[8] https://www.sqlite.org/pragma.html

## Evidence and commit scope

The source baseline is the accepted ENS/engine candidate based on `dd958ab`, not
an unmodified checkout of that commit. The design uses static source inspection;
D01-D10 and R1-R4 above have not been executed. Original SQLite scenarios 6/6 and
the continuation 3/3 remain consumed; this source-only revision adds none.

The named run/report anchors above refer to local scratch evidence, not files
shipped by this repository. Their digests identify historical evidence; access
to that scratch directory is not a substitute for future reproducible product
acceptance. No production configuration, credentials or external provider is
needed to read or review this proposal.

Committing these documents records the proposal and its remaining HOLD. It does
not authorize new runtime experiments, enable R44, waive the recovery gate or
remove the open review requirement.
