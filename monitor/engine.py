from __future__ import annotations

import time
import logging
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from alerts import alert_new_ips, alert_removed_ips
from config_manager import domain_storage_name
from ens_decoder import RECORD_METHOD, WATCH_METHOD, canonical_ens_method
from history_manager import (history_file_path, history_identity, matches_saved_history,
                             persist_history_entry, trim_history_events)
from models import RAW_A_FIELDS, DnsViewSpec, DomainSpec, coerce_domains, raw_a_evidence, Snapshot

from .collect import collect_snapshot
from .diagnostics import diagnostic_reason, provider_label
from .ens_watch import watch_provider_id
from .ip_history import record_sightings
from .lifecycle import update_nxdomain_lifecycle
from .removal_grace import IpRemovalGraceTracker
from .repository import MonitorStateRepository, normalized_domain_specs
from .runtime_state import bump_state_version, clone_history_entry, state_lock
from .state_utils import collect_active_ip_map, collect_domain_managed_ips
from .targets import providers_for


logger = logging.getLogger(__name__)

# Safety: protect shared mutable state when we later add domain-level parallelism.
# Even with current per-domain threading, keeping writes guarded makes behavior deterministic.
_STATE_LOCK = state_lock()

# Best-effort alert dedupe to prevent bursts/duplicates when concurrency increases.
# key: (action, domain, ip) -> last_ts
_ALERT_DEDUPE: Dict[Tuple[str, str, str], int] = {}
_ALERT_DEDUPE_TTL_SECONDS = 60


def mark_query_failure(fail_counts: Dict[Any, int], key: Any) -> int:
    with _STATE_LOCK:
        try:
            count = int(fail_counts.get(key, 0)) + 1
        except Exception:
            count = 1
        fail_counts[key] = count
        return count


def clear_query_failure(fail_counts: Dict[Any, int], key: Any) -> None:
    with _STATE_LOCK:
        fail_counts.pop(key, None)


def drop_snapshot_for_failed_target(current_results: Dict[str, Any], history: Dict[str, Any], name: str, srv: str, ts: Optional[int] = None) -> bool:
    """Drop current snapshot for a domain/server pair. Returns True when something was removed."""
    with _STATE_LOCK:
        removed = False
        try:
            if name in current_results and isinstance(current_results.get(name), dict):
                if srv in current_results[name]:
                    current_results[name].pop(srv, None)
                    removed = True

            if name in history:
                hist_obj = history[name]
                current_map = hist_obj.setdefault('current', {})
                if isinstance(current_map, dict) and srv in current_map:
                    current_map.pop(srv, None)
                    removed = True

                if removed and ts:
                    try:
                        hist_obj.setdefault('meta', {})['last_changed'] = int(ts)
                    except Exception:
                        pass
        finally:
            # Fence a partial removal even when malformed history raises.
            if removed:
                bump_state_version()
        return removed


def _snapshot_dict(snap: Snapshot) -> Dict[str, Any]:
    return snap.to_dict() if isinstance(snap, Snapshot) else {}


_HISTORY_DECODER_KEYS = (
    'txt_decode', 'a_decode', 'a_xor_key',
    'ens_text_key', 'ens_decode', 'ens_xor_byte',
    'ens_node', 'ens_resolver', 'ens_options', 'ens_watch', 'record_state',
    'sns_decode', 'sns_options',
    'dht_public_key', 'dht_options', 'dht_record',
    'rpc_profile', 'rpc_record',
)


def _history_snapshot(value: Any) -> Dict[str, Any]:
    snapshot = _snapshot_dict(value) if isinstance(value, Snapshot) else value
    item = snapshot if isinstance(snapshot, dict) else {}
    out = {
        'values': item.get('values', []),
        'decoded_ips': item.get('decoded_ips', []),
        'ts': item.get('ts', 0),
    }
    if item.get('decoded_endpoints'):
        out['decoded_endpoints'] = item['decoded_endpoints']
    out.update(raw_a_evidence(item))
    for key in _HISTORY_DECODER_KEYS:
        if item.get(key) not in (None, ''):
            out[key] = item[key]
    return out


def _snapshot_changed(previous: Any, current: Snapshot) -> bool:
    """Compare observable DNS values and the provenance used to decode them."""
    prev = _snapshot_dict(previous) if isinstance(previous, Snapshot) else previous
    prev = prev if isinstance(prev, dict) else {}
    current_dict = _snapshot_dict(current)
    if (prev.get('values') or []) != (current_dict.get('values') or []):
        return True
    if (prev.get('decoded_ips') or []) != (current_dict.get('decoded_ips') or []):
        return True
    if (prev.get('decoded_endpoints') or []) != (current_dict.get('decoded_endpoints') or []):
        return True
    if str(prev.get('type') or '').upper() != str(current_dict.get('type') or '').upper():
        return True
    return any(prev.get(key) != current_dict.get(key) for key in _HISTORY_DECODER_KEYS)


def _dedupe_alert(action: str, entries: List[Tuple[str, str, str]]) -> List[Tuple[str, str, str]]:
    """Drop recently-sent duplicate alerts (best effort).

    entries: (ip, domain/label, source_type)
    """
    now = int(time.time())
    keep: List[Tuple[str, str, str]] = []
    with _STATE_LOCK:
        # prune occasionally
        for k, ts in list(_ALERT_DEDUPE.items()):
            if (now - int(ts or 0)) > _ALERT_DEDUPE_TTL_SECONDS:
                _ALERT_DEDUPE.pop(k, None)

        for ip, label, source_type in entries or []:
            key = (action, str(label or ''), str(ip or ''))
            last = _ALERT_DEDUPE.get(key, 0)
            if last and (now - last) <= _ALERT_DEDUPE_TTL_SECONDS:
                continue
            _ALERT_DEDUPE[key] = now
            keep.append((ip, label, source_type))

    return keep


def _domain_storage_name(domain: DomainSpec) -> str:
    return domain_storage_name(vars(domain))


def _is_ens_watch(domain):
    return (str(domain.type).upper() == 'ENS'
            and canonical_ens_method(str(domain.ens_decode or '').strip()) in (WATCH_METHOD, RECORD_METHOD))


def run_domain_cycle(*, state_repository=None, target_lease=None, cycle_id='',
                     cycle_quality=None, positive_observations=None, lookup_runtime=None,
                     target_deadline=None, owned_dht_token=None, dht_finish_out=None,
                     eligible=None, target_complete=None, **kwargs):
    """Production collects privately, admits once, then publishes independently."""
    domain = kwargs['domain']
    if isinstance(domain, DnsViewSpec):
        # Direct cycles can receive the whole server list; recursive owned
        # calls receive one selected provider and the full active set.
        active = providers_for(domain, kwargs.get('active_servers', kwargs['servers']))
        selected = providers_for(domain, active, selection=kwargs['servers'])
        if not selected:
            if cycle_quality is not None:
                cycle_quality.append(False)
            return []
        kwargs.update(servers=selected, active_servers=active)
    if lookup_runtime is not None:
        from .lookup_runtime import NotDispatched
        entries, quality, statuses = [], [], []
        finished_dht = []  # single DHT provider, private to this target cycle
        for server, value, error, ticket in lookup_runtime.collect(
                kwargs['domain'], kwargs['servers'], kwargs.get('registry_view'),
                target_lease, target_deadline):
            if isinstance(error, NotDispatched):
                quality.append(False)
                continue
            args = dict(kwargs, servers=[server], collected_results=[(server, value, error)],
                        retain_last_good=True, summarize=False)
            args['target_complete'] = False
            if error is None:
                args['eligible'] = lambda ticket=ticket: not lookup_runtime.cancelled(ticket)
            elif str(kwargs['domain'].type).upper() == 'RPC' or _is_ens_watch(kwargs['domain']):
                # A started failure may outlive its provider budget, not the
                # target/owner authority. Never extend success-ticket authority.
                args['eligible'] = lambda ticket=ticket: (
                    ticket is not None and ticket.started and not lookup_runtime.stopping
                    and not state_repository.delivery_runtime.stopping
                    and lookup_runtime.clock() < target_deadline)
            if str(kwargs['domain'].type).upper() == 'DHT':
                if error is not None:
                    quality.append(False)
                    continue
                args['owned_dht_token'] = ticket.dht_token
                args['dht_finish_out'] = finished_dht
            provider_quality = []
            entries.extend(run_domain_cycle(state_repository=state_repository,
                target_lease=target_lease, cycle_id=cycle_id, cycle_quality=provider_quality,
                positive_observations=positive_observations, **args))
            admitted = bool(provider_quality) and all(provider_quality)
            quality.append(admitted)
            statuses.append(str(value.query.status).lower() if admitted and value is not None else 'error')
        if cycle_quality is not None:
            cycle_quality.extend(quality or [False])
        complete = (bool(quality) and all(quality)
                    and set(kwargs['servers']) == set(kwargs.get('active_servers', kwargs['servers'])))
        accepted = _owned_lifecycle(state_repository, target_lease, statuses, complete, kwargs,
                         lambda: not lookup_runtime.stopping and lookup_runtime.clock() < target_deadline,
                         finished_dht=finished_dht[0] if len(finished_dht) == 1 else None)
        state_repository.lookup_target_progress(target_lease, complete=complete,
            accepted=bool(accepted), successful=any(s != 'error' for s in statuses))
        return entries
    runtime = getattr(state_repository, 'delivery_runtime', None)
    if runtime is None:
        return _collect_domain_cycle(state_repository=state_repository, target_lease=target_lease,
                                     positive_observations=positive_observations,
                                     cycle_quality=cycle_quality, **kwargs)
    if runtime.stopping:
        if cycle_quality is not None:
            cycle_quality.append(False)
        return []
    import uuid
    candidate = state_repository.observation_candidate(target_lease, append_only=True)
    if candidate is None:
        if cycle_quality is not None:
            cycle_quality.append(False)
        return []
    version, current, history, failures = candidate
    name = target_lease.name
    domain = kwargs['domain']
    admission = {'append_only': True}
    if eligible is not None:
        admission['eligible'] = eligible
    if str(domain.type).upper() == 'DHT':
        token = owned_dht_token if owned_dht_token is not None else state_repository.begin_dht(target_lease, version, history)
        if token is None:
            if cycle_quality is not None:
                cycle_quality.append(False)
            return []
        admission['dht_token'] = token
        if owned_dht_token is None:
            candidate = state_repository.observation_candidate(target_lease, append_only=True)
            if candidate is None:
                return []
            version, current, history, failures = candidate
    providers = kwargs.get('active_servers', kwargs['servers'])
    before = collect_domain_managed_ips({name: current}, name, rtype=domain.type, active_servers=providers)
    private_current, private_history = {name: current}, {name: history}
    private_repo = MonitorStateRepository(private_current, private_history, kwargs['history_dir'], [domain])
    private_lease = private_repo.capture()[name]
    private_lease.target.failures.update(failures)
    private_positive, quality = {}, []
    private_args = dict(kwargs, current_results=private_current, history=private_history)
    if str(domain.type).upper() == 'DHT':
        outer_cancelled = kwargs.get('cancelled')
        private_args['cancelled'] = lambda: (runtime.stopping or not state_repository.valid(target_lease)
                                              or (outer_cancelled is not None and outer_cancelled()))
    entries = _collect_domain_cycle(**private_args, state_repository=private_repo,
        target_lease=private_lease, positive_observations=private_positive,
        persist_candidate=False, cycle_quality=quality)
    after = collect_domain_managed_ips(private_current, name, rtype=domain.type, active_servers=providers)
    observation = None
    if private_positive:
        observation = {'target': name, 'managed_ips': sorted(after), 'before_ips': sorted(before),
            'source_operation_id': uuid.uuid4().hex, 'cycle_id': cycle_id,
            'observed_at': runtime.clock(), 'label': name, 'source_type': str(domain.type).upper(),
            'target_complete': bool(quality) and all(quality) if target_complete is None else target_complete,
            'fresh_positive_ips': sorted(collect_domain_managed_ips(private_positive, name,
                rtype=domain.type, active_servers=providers))}
    accepted = state_repository.accept_observation(target_lease, version, current, history,
                                                   private_lease.target.failures, observation, **admission)
    if cycle_quality is not None:
        cycle_quality.append(accepted and bool(quality) and all(quality))
    if not accepted:
        return []
    if dht_finish_out is not None and admission.get('dht_token') and observation is not None:
        dht_finish_out.append((version + 1, admission['dht_token']))
    if positive_observations is not None:
        for target, providers in private_positive.items():
            positive_observations.setdefault(target, {}).update(providers)
    _persist_admitted(state_repository, target_lease, history, kwargs['history_dir'], version=version + 1,
                      operation=observation['source_operation_id'] if observation else None, eligible=eligible,
                      finished_dht=admission.get('dht_token'))
    # Only the provider branch owns fresh answers. Lifecycle summaries, last-good
    # snapshots, JSON retries and delivery replay must never increment counts.
    if observation and not record_sightings(kwargs['history_dir'], name,
                                            private_positive[name], observation['observed_at']):
        runtime.note_history_failure()
    return entries


def _persist_admitted(repository, lease, history, history_dir, *, version, operation, eligible=None, finished_dht=None):
    runtime = repository.delivery_runtime

    def current():
        return not runtime.stopping and lease.target.version == version and (eligible is None or eligible())

    with runtime.raw_history.pin(lease, version) as prior:
        staged = None
        owned = repository.lookup_runtime is not None and prior is not None

        def commit(temporary, destination):
            nonlocal staged
            if owned:
                staged = history_identity(temporary)
            return repository.commit_history(lease, temporary, destination, eligible=current)

        try:
            if owned:
                destination = history_file_path(history_dir, lease.name)
                saved = lease.target.saved_history
                if (saved and saved[0] == version - 1 and current()
                        and matches_saved_history(destination, history, prior.predecessor, saved[1])):
                    with repository._coord:
                        if (lease.target.saved_history is saved and repository.valid(lease)
                                and not repository.producer_stopping and current()):
                            lease.target.saved_history = (version, saved[1])
                            runtime.history_persistence = 'saved'
                            return
            persistence = persist_history_entry(history_dir, lease.name, history, detailed=True, commit=commit)
        except Exception:
            persistence = 'failed'
        outcome = persistence if isinstance(persistence, str) else ('saved' if persistence else 'failed')
        # Confirm only the actual staged file after both fsyncs. Never carry a
        # proof across a failed/uncertain attempt, new lease or missed version.
        if owned and outcome == 'saved' and staged is not None:
            installed = history_identity(destination)
            if installed and installed[:4] == staged[:4]:
                with repository._coord:
                    if lease.target.version == version and lease.target.active:
                        lease.target.saved_history = (version, installed)
        runtime.history_persistence = outcome
        if outcome != 'saved':
            runtime.note_history_failure()
            runtime.raw_history.remember(lease, prior, history, eligible, operation, finished_dht)


def _owned_lifecycle(repository, lease, statuses, complete, args, eligible, *, finished_dht=None):
    candidate = repository.observation_candidate(lease, append_only=True)
    if candidate is None or repository.producer_stopping or repository.delivery_runtime.stopping or not eligible():
        return
    version, current, history, failures = candidate
    success = sum(status in ('ok', 'nodata') for status in statuses)
    nx = statuses.count('nxdomain')
    errors = statuses.count('error')
    if success or complete:
        update_nxdomain_lifecycle({lease.name: history}, lease.name, len(statuses),
                                 success, nx, errors, int(time.time()))
    else:
        # Incomplete coverage may report counts, never activate absence.
        history.setdefault('meta', {}).update(dns_cycle_total=len(statuses),
            dns_cycle_success_count=success, dns_cycle_nxdomain_count=nx,
            dns_cycle_error_count=errors)
    observation = None
    if complete:
        import uuid
        domain = args['domain']
        ips = sorted(collect_domain_managed_ips({lease.name: current}, lease.name, rtype=domain.type,
                     active_servers=args.get('active_servers', args['servers'])))
        observation = {'target': lease.name, 'managed_ips': ips, 'before_ips': ips,
            'fresh_positive_ips': ips, 'target_complete': True,
            'source_operation_id': uuid.uuid4().hex, 'cycle_id': '',
            'observed_at': repository.delivery_runtime.clock(), 'label': lease.name,
            'source_type': str(domain.type).upper()}
    if repository.accept_observation(lease, version, current, history, failures, observation,
                                     eligible=eligible, append_only=True):
        _persist_admitted(repository, lease, history, args['history_dir'], version=version + 1,
                          operation=observation['source_operation_id'] if observation else None, eligible=eligible,
                          finished_dht=finished_dht[1] if finished_dht and finished_dht[0] == version else None)
        return True
    return False


def _parallel_results(servers, collect, max_workers):
    """Explicit no-owner compatibility adapter; owned lookups never use this pool."""
    with ThreadPoolExecutor(max_workers=max(1, int(max_workers or 1))) as executor:
        futures = {executor.submit(collect, str(server)): str(server) for server in servers}
        for future in as_completed(futures):
            try:
                value = future.result()
            except Exception as error:
                yield futures[future], None, error
            else:
                yield futures[future], value, None


def _collect_domain_cycle(
    *,
    domain: DomainSpec,
    servers: Sequence[str],
    current_results: Dict[str, Any],
    history: Dict[str, Any],
    history_dir: str,
    query_fail_counts: Dict[Any, int],
    max_workers: int = 8,
    state_repository=None,
    target_lease=None,
    positive_observations=None,
    registry_view=None,
    active_servers=None,
    persist_candidate=True,
    cycle_quality=None,
    cancelled=None,
    collected_results=None,
    retain_last_good=False,
    summarize=True,
) -> List[Tuple[str, str, str]]:
    """Run one cycle for a single domain across all servers.

    Updates current_results + history in-place.
    Returns newly added managed IP tuples for this domain:
      [(ip, domain, source_type), ...]
    Updates NXDOMAIN lifecycle.
    """
    query_name = domain.name
    rtype = str(domain.type or 'A').upper()
    watch = _is_ens_watch(domain)
    if watch:
        retain_last_good = True  # A failed candidate decode is not a withdrawal.
    name = _domain_storage_name(domain)
    if not query_name or not name:
        return []

    application_owned = state_repository is not None
    if state_repository is None:
        state_repository = MonitorStateRepository(current_results, history, history_dir, [domain])
        target_lease = state_repository.capture().get(name)
    if not state_repository.valid(target_lease):
        return []
    if application_owned:
        # Counts belong to this incarnation, not the reusable target name.
        query_fail_counts = target_lease.target.failures

    def persist_owned(snapshot, *, final=False):
        # DHT high-water state and its accepted snapshot share one file commit.
        if not persist_candidate or (rtype == 'DHT' and not final):
            return True
        return persist_history_entry(
            history_dir, name, snapshot,
            commit=lambda temporary, destination: state_repository.commit_history(
                target_lease, temporary, destination),
        )

    if rtype == 'DHT':
        servers = ('DHT',)
    active_servers = servers if active_servers is None else active_servers
    provider_slots = {str(server): provider_label(rtype, slot)
                      for slot, server in enumerate(active_servers, 1)}
    domain_prev_managed_ips = collect_domain_managed_ips(current_results, name, rtype=rtype,
                                                        active_servers=active_servers)
    added_alert_tuples: List[Tuple[str, str, str]] = []

    def collect_owned(server):
        if rtype == 'DHT':
            def stopped():
                return not state_repository.valid(target_lease) or (cancelled is not None and cancelled())
            return collect_snapshot(domain, server, cancelled=stopped)
        if registry_view is None:  # Direct helper compatibility, not production bootstrap.
            return collect_snapshot(domain, server)
        from decoder_registry import use_registry
        with use_registry(registry_view):
            return collect_snapshot(domain, server)

    # Query all servers in parallel (bounded).
    # Note: dnspython releases the GIL during network IO; threading helps.
    domain_query_total = 0
    domain_success_count = 0
    domain_nxdomain_count = 0
    domain_error_count = 0
    attempt_dirty = False

    results = (collected_results if collected_results is not None else
               _parallel_results(servers, collect_owned, max_workers))
    try:
        for submitted_server, collected, exc in results:
            domain_query_total += 1
            if rtype == 'ENS':
                # Store attempt quality separately from the last valid candidate.
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    meta = history[name].setdefault('meta', {})
                    if watch:
                        ok = (exc is None and collected is not None and collected.snapshot is not None
                              and collected.query.status == 'ok')
                        error = exc if exc is not None or collected is None else collected.query.error
                        meta['ens_watch_source'] = watch_provider_id(submitted_server, domain)
                        meta['ens_watch_attempt'] = {
                            'status': 'ok' if ok else 'error', 'observed_at': int(time.time()),
                            'reason': None if ok else diagnostic_reason(error),
                        }
                        attempt_dirty = True
                        bump_state_version()
                    elif meta.pop('ens_watch_attempt', None) is not None:
                        meta.pop('ens_watch_source', None)
                        attempt_dirty = True
                        bump_state_version()
            if exc is not None:
                domain_error_count += 1
                if cycle_quality is not None:
                    cycle_quality.append(False)
                fail_key = (name, submitted_server, rtype)
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    fail_count = mark_query_failure(query_fail_counts, fail_key)
                    if rtype == 'RPC':
                        history[name].setdefault('meta', {})['rpc_observation'] = {
                            'status': 'error', 'observed_at': int(time.time()),
                            'reason': diagnostic_reason(exc),
                        }
                        bump_state_version()
                logger.error('Query worker failed; provider=%s consecutive=%s reason=%s',
                             provider_slots.get(submitted_server, provider_label(rtype, 0)),
                             fail_count, diagnostic_reason(exc))
                continue
            label = provider_slots.get(submitted_server, provider_label(rtype, 0))
            if rtype == 'RPC':
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    history[name].setdefault('meta', {})['rpc_observation'] = deepcopy(collected.rpc_observation)
                    bump_state_version()
            if rtype == 'DHT':
                from dht_query import reconcile_dht
                from .dht_support import record_snapshot, attempt_metadata, failure_reason
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    prior_state = deepcopy(history[name].get('meta', {}).get('dht_state'))
                    prior_attempt = deepcopy(history[name].get('meta', {}).get('dht_observation'))
                observation = collected.dht_observation or {'records': [], 'coverage': {}}
                if cancelled is not None and cancelled():
                    observation = {'records': [], 'status': 'cancelled', 'coverage': {'termination': 'cancelled'}}
                try:
                    # Crypto/decoding is outside the shared state lock.
                    outcome = reconcile_dht(prior_state, observation, domain.dht_public_key)
                except Exception as error:
                    outcome = {'state': prior_state, 'status': 'no_verified_record', 'record': None,
                               'coverage': {'globally_complete': False}, 'error_code': failure_reason(error)}
                    observation = {'records': [], 'coverage': {}}
                ts_attempt = int(time.time())
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    meta = history[name].setdefault('meta', {})
                    if meta.get('dht_state') != prior_state:
                        domain_error_count += 1
                        if cycle_quality is not None:
                            cycle_quality.append(False)
                        continue
                    if outcome['state'] is not None:
                        meta['dht_state'] = outcome['state']
                    meta['dht_observation'] = attempt_metadata(outcome, observation, prior_attempt, ts_attempt)
                    collected.snapshot = record_snapshot(domain, outcome['record'], ts_attempt)
                    collected.query.status = 'ok' if collected.snapshot is not None else 'error'
                    bump_state_version()
            srv = collected.query.server
            status = str(collected.query.status or 'error').lower()
            if cycle_quality is not None:
                cycle_quality.append(status in ('ok', 'nodata', 'nxdomain') and collected.snapshot is not None)
            fail_key = (name, srv, rtype)

            if status == 'nxdomain':
                domain_nxdomain_count += 1
                logger.info('Query NXDOMAIN; provider=%s', label)
            elif status in ('ok', 'nodata'):
                domain_success_count += 1
            elif status == 'error':
                domain_error_count += 1

            if status == 'error':
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    fail_count = mark_query_failure(query_fail_counts, fail_key)
                logger.warning('Query failed; provider=%s consecutive=%s reason=%s',
                               label, fail_count, diagnostic_reason(getattr(collected.query, 'error', None)))
                # The owned path reports, but never converts failure into absence.
                if fail_count >= 3 and retain_last_good:
                    logger.info('Retained stale snapshot; provider=%s consecutive=%s', label, fail_count)
                # Drop stale snapshot only in the no-owner compatibility path.
                if fail_count >= 3 and rtype not in ('DHT', 'RPC') and not retain_last_good:
                    ts_fail = int(time.time())
                    with _STATE_LOCK:
                        if not state_repository.valid(target_lease):
                            return []
                        removed = drop_snapshot_for_failed_target(current_results, history, name, srv, ts=ts_fail)
                        hist_to_persist = clone_history_entry(history.get(name)) if removed else None
                    if removed:
                        logger.info('Removed stale snapshot; provider=%s consecutive=%s', label, fail_count)
                        try:
                            persist_owned(hist_to_persist)
                        except Exception:
                            pass
                continue

            with _STATE_LOCK:
                if not state_repository.valid(target_lease):
                    return []
                clear_query_failure(query_fail_counts, fail_key)
            snap = collected.snapshot
            if snap is None:
                continue

            ts = int(snap.ts or time.time())
            with _STATE_LOCK:
                if state_repository.valid(target_lease) and positive_observations is not None:
                    positive_observations.setdefault(name, {})[srv] = _snapshot_dict(snap)
            with _STATE_LOCK:
                if not state_repository.valid(target_lease):
                    return []
                prev_obj = current_results[name].get(srv)
                hist_obj = history[name]
            prev = Snapshot.from_legacy(prev_obj) if isinstance(prev_obj, dict) else None
            # initial population
            if prev_obj is None:
                hist_to_persist = None
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    hist_obj = history[name]
                    current_results[name][srv] = _snapshot_dict(snap)
                    try:
                        hist_obj.setdefault('current', {})[srv] = _snapshot_dict(snap)
                        meta = hist_obj.setdefault('meta', {})
                        meta.setdefault('first_seen', ts)
                        meta.setdefault('last_changed', ts)
                    finally:
                        # Current is published even if a later history update fails.
                        bump_state_version()
                    hist_to_persist = clone_history_entry(hist_obj)
                logger.info('INIT snapshot; provider=%s values=%s decoded=%s',
                            label, len(snap.values), len(snap.decoded_ips))
                try:
                    persist_owned(hist_to_persist)
                except Exception:
                    pass
                continue

            # changed?
            changed = _snapshot_changed(prev_obj if isinstance(prev_obj, dict) else prev, snap)

            if changed:
                hist_to_persist = None
                ev = {
                    'ts': ts,
                    'server': watch_provider_id(srv) if watch else srv,
                    'type': rtype,
                    'old': _history_snapshot(prev_obj if isinstance(prev_obj, dict) else prev),
                    'new': _history_snapshot(snap),
                }
                # Same-type and untyped legacy events keep their original shape.
                if prev is not None and prev_obj.get('type') and prev.type != rtype:
                    ev['old']['type'] = prev.type
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    hist_obj = history[name]
                    # Owned reducers append only to their private delta. Preserve
                    # the legacy helper's list identity, but detach provider arrays.
                    events = hist_obj.setdefault('events', [])
                    events.append(deepcopy(ev))
                    try:
                        hist_obj['events'] = trim_history_events(events)
                        meta = hist_obj.setdefault('meta', {})
                        dropped = len(events) - len(hist_obj['events'])
                        if dropped:
                            meta['events_discarded'] = meta.get('events_discarded', 0) + dropped
                        meta['last_changed'] = ts
                        meta.setdefault('first_seen', ev['old'].get('ts', ts) if isinstance(ev.get('old'), dict) else ts)
                        hist_obj.setdefault('current', {})[srv] = _snapshot_dict(snap)
                        current_results[name][srv] = _snapshot_dict(snap)
                    finally:
                        # The event is published even if a later history update fails.
                        bump_state_version()
                    hist_to_persist = clone_history_entry(hist_obj)
                logger.info('CHANGED snapshot; provider=%s values=%s decoded=%s',
                            label, len(snap.values), len(snap.decoded_ips))
            elif (prev is not None and snap.raw_a_ts is not None and
                  (prev.raw_a_values != snap.raw_a_values or prev.raw_a_count != snap.raw_a_count
                   or prev.raw_a_omitted != snap.raw_a_omitted)):
                # The managed snapshot did not move. Refresh only the evidence,
                # never the fresh provider observation used for IP sightings.
                updated = {k: v for k, v in prev_obj.items() if k not in RAW_A_FIELDS}
                updated.update(raw_a_evidence(vars(snap)))
                with _STATE_LOCK:
                    if not state_repository.valid(target_lease):
                        return []
                    hist_obj = history[name]
                    hist_obj.setdefault('current', {})[srv] = deepcopy(updated)
                    current_results[name][srv] = updated
                    bump_state_version()
                    hist_to_persist = clone_history_entry(hist_obj)
            else:
                continue
            try:
                persist_owned(hist_to_persist)
            except Exception:
                pass
    finally:
        # Only this consumer's parallel generator is ours to retire.
        if collected_results is None:
            results.close()

    # As in _owned_lifecycle, a partial view may clear an absence on success
    # but must not activate one on behalf of unobserved group members.
    if summarize and (not isinstance(domain, DnsViewSpec) or domain_success_count
                      or (not domain_error_count and domain_query_total == len(active_servers))):
        # Update per-domain NXDOMAIN lifecycle metadata once per domain cycle.
        try:
            ts_cycle = int(time.time())
            hist_to_persist = None
            with _STATE_LOCK:
                if not state_repository.valid(target_lease):
                    return []
                had_meta = bool(history[name].get('meta'))
                lifecycle_changed = update_nxdomain_lifecycle(
                    history,
                    name,
                    domain_query_total,
                    domain_success_count,
                    domain_nxdomain_count,
                    domain_error_count,
                    ts_cycle,
                )
                # Even default lifecycle fields admit a new domain_meta projection.
                if lifecycle_changed or (not had_meta and bool(history[name].get('meta'))):
                    bump_state_version()
                # Compatibility cycles have no separate admitted-state writer.
                # A repeated failure may change only the attempt, not lifecycle.
                if lifecycle_changed or attempt_dirty:
                    hist_to_persist = clone_history_entry(history.get(name))
            if hist_to_persist is not None:
                try:
                    persist_owned(hist_to_persist)
                except Exception:
                    pass
        except Exception:
            pass

    if rtype == 'DHT':
        with _STATE_LOCK:
            if not state_repository.valid(target_lease):
                return []
            dht_history = clone_history_entry(history[name])
        persist_owned(dht_history, final=True)

    # Domain-level change extraction (alert sending happens at full-cycle level).
    try:
        domain_now_managed_ips = collect_domain_managed_ips(current_results, name, rtype=rtype,
                                                           active_servers=active_servers)
        added_ips = sorted(domain_now_managed_ips - domain_prev_managed_ips)
        if added_ips:
            added_alert_tuples.extend([(ip, name, rtype) for ip in added_ips])
    except Exception:
        pass
    return added_alert_tuples


from security.jobs import audited_force


class CycleResult(dict):
    """Compatible active map plus fresh positive query evidence for forces."""
    def __init__(self, active, positive, complete=True, target_complete=None):
        super().__init__(active)
        self.positive = positive
        self.complete = complete
        self.target_complete = dict(target_complete or {})


class OwnedScan:
    """Lazy configured traversal; fresh evidence never includes cached providers."""
    def __init__(self, args, *, snapshot=None):
        import uuid
        self.args = args
        self.snapshot = snapshot
        self.job = args.get('force_req')
        self.repo = args['state_repository']
        self.domains = normalized_domain_specs(args['domains_raw'])
        self.leases = args['target_leases']
        self.registry = args.get('registry_view')
        self.positive = {}
        self.quality = {}
        self.cycle_id = uuid.uuid4().hex
        self.pending = 0
        self.exhausted = False
        self.invalid = False
        if self.job is not None:
            self.leases = self.job.get('_target_leases')
            self.registry = self.job.get('_registry_view', self.registry)
            self.invalid = (self.leases is None or self.job.get('_terminal_outcome') is not None
                            or not all(self.repo.valid(lease) for lease in self.leases.values()))
            targets = [] if self.invalid else [deepcopy(lease.target.definition)
                                               for lease in self.leases.values()]
        else:
            targets = self.domains
        self.iterator = self._descriptors(targets)

    def _descriptors(self, targets):
        args, job = self.args, self.job or {}
        for domain in targets:
            name = _domain_storage_name(domain)
            quality = self.quality.setdefault(name, [])
            lease = (self.leases or {}).get(name)
            if not self.repo.valid(lease):
                quality.append(False)
                continue
            servers = providers_for(domain, args['servers'],
                job.get('ens_rpc_url', args.get('ens_rpc_url')),
                job.get('sns_proxy_hosts', args.get('sns_proxy_hosts')), selection=job.get('servers'))
            if not servers:
                quality.append(False)
                continue
            yield dict(domain=domain, servers=servers, current_results=args['current_results'],
                history=args['history'], history_dir=args['history_dir'], query_fail_counts={},
                max_workers=args['max_workers'], state_repository=self.repo, target_lease=lease,
                registry_view=self.registry, positive_observations=self.positive,
                cycle_quality=quality, cycle_id=self.cycle_id,
                active_servers=providers_for(domain, args['servers'], args.get('ens_rpc_url'),
                                             args.get('sns_proxy_hosts')))

    def result(self):
        from .targets import active_target_projection
        args = self.args
        projection = active_target_projection(self.domains, args['servers'],
            args.get('ens_rpc_url'), args.get('sns_proxy_hosts'))
        target_complete = {name: bool(value) and all(value) and self.repo.valid((self.leases or {}).get(name))
                           for name, value in self.quality.items()}
        complete = (not self.invalid and not self.repo.producer_stopping
                    and not self.repo.delivery_runtime.stopping and all(target_complete.values()))
        return CycleResult(collect_active_ip_map(args['current_results'], active_providers=projection),
            collect_active_ip_map(self.positive, active_providers=projection), complete, target_complete)

    def finish_force(self):
        from security.jobs import finish_force
        result = self.result()
        accepted = False
        try:
            if not self.invalid:
                accepted, _ = reconcile_scan(self.repo.delivery_runtime.config, self.snapshot,
                                             {}, result, None)
        finally:
            finish_force(self.job, 'completed' if accepted else 'failure')


@audited_force
def run_full_cycle(
    *,
    domains_raw: List[Any],
    servers: Sequence[str],
    current_results: Dict[str, Any],
    history: Dict[str, Any],
    history_dir: str,
    query_fail_counts: Dict[Any, int],
    max_workers: int = 8,
    force_req: Optional[Dict[str, Any]] = None,
    ens_rpc_url: Optional[str] = None,
    sns_proxy_hosts: Optional[List[str]] = None,
    suppressed_added_ips: Optional[Set[str]] = None,
    state_repository=None,
    target_leases=None,
    registry_view=None,
    lookup_runtime=None,
) -> Dict[str, Any]:
    """Run a full scan cycle across domains.

    Returns the updated active_ip_map (for removal reconciliation).
    """
    if lookup_runtime is not None:
        args = dict(domains_raw=domains_raw, servers=servers, current_results=current_results,
            history=history, history_dir=history_dir, max_workers=max_workers, force_req=force_req,
            ens_rpc_url=ens_rpc_url, sns_proxy_hosts=sns_proxy_hosts, state_repository=state_repository,
            target_leases=target_leases if target_leases is not None else state_repository.capture(),
            registry_view=registry_view)
        scan = OwnedScan(args)
        result = lookup_runtime.run_scan(scan)
        if force_req is not None and (scan.invalid or state_repository.producer_stopping
                or state_repository.delivery_runtime.stopping
                or not all(state_repository.valid(lease) for lease in (scan.leases or {}).values())):
            from security.jobs import finish_force
            finish_force(force_req, 'failure')
        return result
    domains: List[DomainSpec] = normalized_domain_specs(domains_raw)

    # Optional forced resolve subset.
    if force_req and 'domains' in force_req:
        target_domains = coerce_domains(force_req.get('domains') or [])
    else:
        target_domains = domains

    target_servers_override = force_req.get('servers') if force_req and 'servers' in force_req else None

    application_owned = state_repository is not None
    if state_repository is None:
        state_repository = MonitorStateRepository(current_results, history, history_dir, domains)
    if force_req and '_target_leases' in force_req:
        # Original admission tokens are authoritative; never use freshly
        # captured tokens to resurrect old queued intent.
        target_leases = force_req['_target_leases']
        registry_view = force_req.get('_registry_view', registry_view)
        from copy import deepcopy
        # The envelope is not target authority. Execute detached copies of the
        # definitions owned by original admission tokens, including every token.
        target_domains = [deepcopy(lease.target.definition) for lease in target_leases.values()
                          if lease is not None]
        if force_req.get('_terminal_outcome') is not None or not all(
                state_repository.valid(lease) for lease in target_leases.values()):
            from security.jobs import finish_force
            finish_force(force_req, 'failure')
            return {}
    elif force_req and application_owned:
        # Legacy helper requests without a repository are allowed below; an
        # application-owned repository never grants missing admission tokens.
        from security.jobs import finish_force
        finish_force(force_req, 'failure')
        return {}
    if target_leases is None:
        target_leases = state_repository.capture()

    import uuid
    cycle_id = uuid.uuid4().hex
    cycle_quality = []
    delivery_runtime = getattr(state_repository, 'delivery_runtime', None)
    positive_observations = {}
    cycle_added_tuples: List[Tuple[str, str, str]] = []
    def descriptors():
        for ds in target_domains:
            target_lease = target_leases.get(_domain_storage_name(ds))
            if not state_repository.valid(target_lease):
                cycle_quality.append(False)
                continue
            # Even the compatibility force adapter must use configured
            # membership, not a replacement definition from the envelope.
            if isinstance(target_lease.target.definition, DnsViewSpec):
                ds = target_lease.target.definition
            svr_list = providers_for(
                ds, servers,
                force_req.get('ens_rpc_url', ens_rpc_url) if force_req else ens_rpc_url,
                force_req.get('sns_proxy_hosts', sns_proxy_hosts) if force_req else sns_proxy_hosts,
                selection=target_servers_override)
            if not svr_list:
                if isinstance(ds, DnsViewSpec):
                    cycle_quality.append(False)
                continue
            yield dict(domain=ds, servers=svr_list, current_results=current_results,
                history=history, history_dir=history_dir, query_fail_counts=query_fail_counts,
                max_workers=max_workers, state_repository=state_repository, target_lease=target_lease,
                positive_observations=positive_observations, registry_view=registry_view,
                cycle_id=cycle_id, cycle_quality=cycle_quality,
                active_servers=providers_for(ds, servers, ens_rpc_url, sns_proxy_hosts))

    results = (run_domain_cycle(**args) for args in descriptors())
    for domain_added in results:
        if domain_added:
            cycle_added_tuples.extend(domain_added)

    # Added-IP alerts are sent once per full cycle (not per domain/server).
    if cycle_added_tuples:
        suppressed = {str(ip).strip() for ip in (suppressed_added_ips or set()) if str(ip or '').strip()}
        if suppressed:
            before_count = len(cycle_added_tuples)
            cycle_added_tuples = [entry for entry in cycle_added_tuples if str(entry[0]) not in suppressed]
            suppressed_count = before_count - len(cycle_added_tuples)
            if suppressed_count:
                logger.info("Suppressed %s reappeared-IP addition alert(s) during removal grace", suppressed_count)

    if cycle_added_tuples and delivery_runtime is None:
        deduped_added = state_repository.admit_additions(target_leases, cycle_added_tuples, _dedupe_alert)
        if deduped_added:
            try:
                scope = 'force' if (force_req and 'domains' in force_req) else 'full'
                if target_servers_override is not None:
                    server_targets = len([str(x).strip() for x in (target_servers_override or []) if str(x).strip()])
                else:
                    server_targets = len([str(x).strip() for x in (servers or []) if str(x).strip()])
                alert_new_ips(
                    deduped_added,
                    context={
                        'scan_scope': scope,
                        'domain_targets': len(target_domains),
                        'server_targets': int(server_targets),
                    },
                )
            except Exception:
                pass

    if force_req and not all(state_repository.valid(target_leases.get(_domain_storage_name(ds)))
                             for ds in target_domains):
        from security.jobs import finish_force
        finish_force(force_req, 'failure')
        return {}

    # Projection always uses the complete configured provider set, even when
    # this execution selected a DNS subset. Retired raw history stays intact.
    from .targets import active_target_projection
    projection = active_target_projection(domains, servers, ens_rpc_url, sns_proxy_hosts)
    return CycleResult(collect_active_ip_map(current_results, active_providers=projection),
                       collect_active_ip_map(positive_observations, active_providers=projection),
                       complete=all(cycle_quality))


def reconcile_scan(store, snapshot, previous, current, tracker):
    """Admission of baseline/grace is atomic relative to config publication."""
    runtime = getattr(store.state_repository, 'delivery_runtime', None)
    if runtime is not None:
        if runtime.stopping or store.state_repository.producer_stopping:
            return False, previous
        accepted = runtime.complete(snapshot, current)
        return accepted, (current if accepted and snapshot.force_req is None
                          and getattr(current, 'complete', True) else previous)
    with store.lock:
        if snapshot.force_req is not None:
            job = snapshot.force_req
            leases = job.get('_target_leases')
            if job.get('_terminal_outcome') == 'failure' or leases is None:
                return False, previous
            accepted = store.state_repository.admit_force_positive(
                leases, lambda: tracker.cancel_present(getattr(current, 'positive', {})))
            return accepted, previous
        accepted, removed = store.state_repository.admit_reconciliation(
            snapshot.generation, snapshot.target_leases,
            lambda: _dedupe_alert('Removed', tracker.reconcile(previous, current)))
    if not accepted:
        return False, previous
    if removed:
        try:
            alert_removed_ips(removed, context={
                'scan_scope': 'full', 'domain_targets': len(snapshot.domains),
                'server_targets': len(snapshot.servers)})
        except Exception:
            pass
    return True, current


def reconcile_removed_ips(
    active_ip_map_prev: Dict[str, Any],
    active_ip_map_now: Dict[str, Any],
    context: Optional[Dict[str, Any]] = None,
    removal_tracker: Optional[IpRemovalGraceTracker] = None,
) -> Dict[str, Any]:
    """Reconcile removals, deferring alerts when a grace tracker is supplied.

    The no-tracker path retains the historical immediate-removal behavior for
    compatibility with direct callers. The monitor runtime supplies a
    persistent 24-hour tracker.
    """
    tracker = removal_tracker or IpRemovalGraceTracker(grace_seconds=0)
    removed_tuples = tracker.reconcile(active_ip_map_prev, active_ip_map_now)
    if removed_tuples:
        removed_tuples = _dedupe_alert('Removed', removed_tuples)
        if removed_tuples:
            try:
                alert_removed_ips([(ip, label, _t) for (ip, label, _t) in removed_tuples], context=context)
            except Exception:
                pass
    return active_ip_map_now
