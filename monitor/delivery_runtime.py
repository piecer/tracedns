"""Per-application delivery composition; no provider work in source publication."""
from copy import deepcopy
import hashlib
import hmac
import json
import math
import threading
import time

from alerts import render_teams_body, select_alert_configuration
from .delivery_adapters import DestinationRegistry
from .delivery_diagnostics import normalize_diagnostic
from .delivery_types import provider_result
from .delivery_store import DeliveryStore
from .delivery_worker import DeliveryWorker
from .delivery_progress import counter, elapsed
from .ip_history import recover_sightings
from .state_utils import collect_domain_managed_ips
from .targets import providers_for
from .removal_grace import load_legacy_grace
from .raw_history_retry import RawHistoryRetry


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True).encode()).hexdigest()


def render_batch(entries, action, created):
    # Explicit three-argument adapter: created is NOT the renderer's context.
    return render_teams_body(action, entries, {'created': created})


class DeliveryRuntime:
    def __init__(self, config_store, *, history_dir, clock=time.time, limits=None,
                 transport=None, ini_path='config.ini'):
        self.config = config_store
        self.repository = config_store.state_repository
        self.clock = clock
        self.store = DeliveryStore(history_dir, clock=clock, limits=limits, render=render_batch)
        self._lookup_health = {'last_attempt_at': None, 'last_success_at': None, 'in_flight': 0,
                               'failed_targets': 0, 'uncertain_targets': 0, 'coverage': 'unknown', 'counts_stale': True}
        self._recovery_health = ('recovering', None)
        self._transport = transport
        self._history_dir = history_dir
        self.registry = None
        self._pending_bindings = None
        self._repair_channels = {}
        self._apply_retry = None
        self._source_refresh_pending = False
        self._channel = 0
        self._sighting_progress = {}
        self._stopping = False
        self._teams_test_gate = threading.Lock()
        self._teams_test_clock = time.monotonic
        self._teams_test_next = 0.0
        self.history_persistence = 'saved'
        self.raw_history = RawHistoryRetry(self, history_dir, ini_path)
        self._restore_dht_checkpoints()
        with self.config.lock, self.repository._coord:
            self.selected_alerts = select_alert_configuration(self.config.raw, ini_path)
            self._enabled_channels = self._destination_flags(self.selected_alerts)
            self.store.bootstrap(self.projection(), load_legacy_grace(history_dir), self.authority())
            self.repository.delivery_runtime = self
            self.repository._publish_lookup_health()
        self.raw_history.recover(startup=True)
        if not recover_sightings(history_dir):
            self.note_history_failure()
        self._attach_registry()
        from mispupdate_code import run_observation_hook
        self.worker = DeliveryWorker(self.store, claim_admission=self.claim_admission, clock=clock,
                                     maintenance=self.maintain_delivery,
                                     observation_hook=run_observation_hook, sightings_step=self.sightings_step)

    @staticmethod
    def _destination_flags(selected):
        return tuple(bool(selected.get(key)) for key in ('teams_webhook', 'misp_url'))

    def publish_lookup_health(self, summary):
        self._lookup_health = dict(summary)

    def health_snapshot(self, *, include_progress=False):
        health, counts_age, retries, targets, absence = self.store.progress_health_snapshot()
        for channel, enabled in zip(('teams', 'misp'), self._enabled_channels):
            health['channels'][channel]['enabled'] = enabled
        if health['status'] == 'disabled' and any(self._enabled_channels):
            health['status'] = 'ok'
        progress = self.worker.progress_snapshot()
        unavailable = progress['state'] in ('stalled', 'failed', 'stopping', 'stopped', 'not_started')
        required = any(c['enabled'] or c['pending'] or c['blocked'] for c in health['channels'].values())
        recovery_state, retry_at = self._recovery_health
        if progress['state'] == 'failed':
            recovery_state = 'failed'
        elif progress['state'] in ('stopping', 'stopped'):
            recovery_state = 'stopped'
        elif recovery_state == 'ready' and not health['storage_ok']:
            recovery_state = 'recovering'
        if (unavailable and required or progress['state'] in ('stalled', 'failed') or not health['storage_ok']
                or recovery_state in ('failed', 'uncertain')):
            health['status'] = 'degraded'
        for channel, item in progress['channels'].items():
            queue = health['channels'][channel]
            if progress['operation'] is not None and progress['channel'] == channel:
                continue
            item['state'] = ('blocked' if queue['blocked'] else
                             'unavailable' if unavailable and (queue['pending'] or retries[channel]) else
                             'disabled' if not queue['enabled'] else 'queued' if queue['pending'] else
                             'retry_wait' if retries[channel] else 'idle')
        if include_progress:
            health.update(progress_version=1, counts_age_seconds=counts_age, progress=progress,
                          recovery={'state': recovery_state,
                                    'retry_in_seconds': counter(elapsed(retry_at, self.store._monotonic())),
                                    'targets_rebaselining': targets, 'absence_state': absence},
                          lookup=dict(self._lookup_health))
        return health

    def maintain_delivery(self, now):
        if not self.stopping and not recover_sightings(self._history_dir):
            self.store.note_history_failure(blocking=False)
        state = self.store.recover_delivery(now)
        self._recovery_health = (state['state'], self.store._recovery_next or None)
        if self.stopping or state['state'] not in ('ready', 'recovering'):
            return state
        if self.store.needs_bootstrap():
            legacy = load_legacy_grace(self._history_dir)
            with self.config.lock, self.repository._coord:
                if not self.stopping:
                    self.store.bootstrap(self.projection(), legacy, self.authority())
        elif state['state'] == 'recovering':
            return state  # busy owner or another bounded abandoned-claim page
        self.raw_history.recover()
        with self.config.lock, self.repository._coord:
            if (self._source_refresh_pending and self.repository.lookup_runtime is not None
                    and not self.stopping):
                refreshed = self.store.refresh_configuration(self.authority(), self.projection())
                self._source_refresh_pending = not refreshed['ledger_committed']
        with self.config.lock, self.repository._coord:
            candidate = ({'alerts': deepcopy(self.selected_alerts), 'config_revision': self.revision()}
                         if (self.registry is None and self._pending_bindings is None
                             or self._apply_retry == self.revision()) else None)
        if candidate is not None and not self.stopping:
            self.apply_configuration(candidate)
        with self.config.lock, self.repository._coord:
            if (self._repair_channels and self._pending_bindings is None and self.registry is not None
                    and self.registry.revision == self.revision() and not self.stopping):
                epochs = dict(self._repair_channels)
                applied = self.store.configuration_applied(epochs, apply_epochs=epochs)
                if applied['ledger_committed']:
                    self._repair_channels = {c: r for c, r in self._repair_channels.items()
                                             if epochs.get(c) != r}
        return state

    @property
    def stopping(self):
        return self._stopping or self.config.stop_requested

    @stopping.setter
    def stopping(self, value):
        self._stopping = bool(value)

    def _restore_dht_checkpoints(self):
        from .dht_support import restore_checkpoint
        from .runtime_state import state_lock, bump_state_version
        with self.config.lock:
            leases = self.repository.capture()
        if self.repository.startup_cleanup_allowed:
            self.store.prune_dht(set(leases))
        for name, lease in leases.items():
            if lease.target.definition.type != 'DHT':
                continue
            available, value = self.store.load_dht_checkpoint(name)
            if not available or value is None:
                continue
            try:
                state, snapshot = restore_checkpoint(lease.target.definition, value,
                    previous=lease.history.get('meta', {}).get('dht_state'))
            except (ValueError, TypeError, KeyError):
                # Leave corrupt evidence untouched; begin_dht's exact checkpoint
                # comparison denies replacement rather than adopting old history.
                self.store.enter_gap('delivery_storage', {})
                continue
            with self.config.lock, self.repository._coord, state_lock():
                if not self.repository.valid(lease):
                    continue
                lease.history.setdefault('meta', {})['dht_state'] = state
                if snapshot is not None:
                    lease.current['DHT'] = snapshot.to_dict()
                    lease.history.setdefault('current', {})['DHT'] = snapshot.to_dict()
                bump_state_version()

    def revision(self):
        return self.config.raw.get('_config_revision', self.config.raw.get('config_revision', 0))

    def signature(self, lease):
        cfg = self.config.raw
        definition = vars(lease.target.definition)
        return digest([definition, providers_for(lease.target.definition, cfg.get('servers', []),
                       cfg.get('ens_rpc_url'), cfg.get('DEFAULT_SNS_PROXY_HOSTS',
                       cfg.get('DEFAULT_SOLAR_PROXY_HOSTS', []))),
                       cfg.get('custom_decoders', []), cfg.get('custom_a_decoders', [])])

    def authority(self):
        leases = self.repository.capture()
        return {'valid': not self.stopping, 'revision': self.revision(),
                'signature': digest({name: self.signature(lease) for name, lease in leases.items()})}

    def projection(self):
        cfg = self.config.raw
        result = {}
        for name, lease in self.repository.capture().items():
            domain = lease.target.definition
            providers = providers_for(domain, cfg.get('servers', []), cfg.get('ens_rpc_url'),
                                      cfg.get('DEFAULT_SNS_PROXY_HOSTS', cfg.get('DEFAULT_SOLAR_PROXY_HOSTS', [])))
            result[name] = {'ips': sorted(collect_domain_managed_ips(
                self.repository.current, name, rtype=domain.type, active_servers=providers)),
                'signature': self.signature(lease), 'label': name}
        return result

    def _attach_registry(self):
        with self.config.lock, self.repository._coord:
            key = self.store.binding_key()
            revision = self.revision()
            selected = deepcopy(self.selected_alerts)
        if key is None:
            return
        registry = DestinationRegistry(key, transport=self._transport)
        try:
            registry.apply(selected, revision=revision)
        except Exception:
            registry.apply(selected, revision=revision, applied=False)
        with self.config.lock, self.repository._coord:
            if self.revision() == revision and not self.stopping and self._pending_bindings is None:
                self.registry = registry

    def bindings(self):
        if self._pending_bindings is not None:
            return deepcopy(self._pending_bindings)
        if self.registry is None:
            return []
        return [self.registry.capture(channel, value['binding_id'], 'Added',
                revision=self.revision()).descriptor()
                for channel, value in self.registry.descriptors().items()]

    def configuration_committed(self, candidate, repair_channels=()):
        """Cheap descriptor fencing inside CONFIG -> repository; no adapter I/O."""
        with self.repository._coord:
            self.selected_alerts = deepcopy(candidate['alerts'] if 'alerts' in candidate else self.selected_alerts)
            self._enabled_channels = self._destination_flags(self.selected_alerts)
            key = self.store.binding_key()
            pending = []
            if key is not None:
                config = self.selected_alerts if isinstance(self.selected_alerts, dict) else {}
                for channel in ('teams', 'misp'):
                    endpoint = str(config.get('teams_webhook' if channel == 'teams' else 'misp_url') or '')
                    event = str(config.get('push_event_id') or '') if channel == 'misp' else ''
                    raw = json.dumps([channel, endpoint, event], separators=(',', ':')).encode()
                    pending.append({'channel': channel, 'binding_id': hmac.new(key, raw, hashlib.sha256).hexdigest(),
                        'enabled': bool(endpoint), 'ready': False,
                        'allow_removed': channel == 'teams' or str(config.get('misp_remove_on_absent', '')).lower()
                            in ('true', '1', 'yes', 'on'), 'error': 'adapter_unapplied'})
            self._pending_bindings = pending
            self._apply_retry = None  # ConfigService still owns its first apply
            self._repair_channels.update({channel: self.revision() for channel in repair_channels})
            refreshed = self.store.refresh_configuration(self.authority(), self.projection())
            self._source_refresh_pending = not refreshed['ledger_committed']
            return [] if refreshed['ledger_committed'] else ['delivery_configuration_refresh_failed']

    def apply_configuration(self, candidate):
        # Maintenance can race ConfigService. Build an unpublished registry;
        # never mutate the live one before revalidating committed authority.
        revision = candidate['config_revision']
        with self.config.lock, self.repository._coord:
            if self.stopping or revision != self.revision():
                return []
            selected = deepcopy(candidate['alerts'] if 'alerts' in candidate else self.selected_alerts)
            epochs = dict(self._repair_channels)
            registry = self.registry
            # The old registry is detached before local validation. Concurrent
            # config apply builds another owner; stale work cannot mutate it.
            self.registry = None
        warnings = []
        key = self.store.binding_key()
        if key is not None:
            try:
                if registry is None:
                    registry = DestinationRegistry(key, transport=self._transport)
                registry.apply(selected, revision=revision)
            except Exception:
                warnings.append('alerts_runtime_apply_failed')
                try:
                    if registry is not None:
                        registry.apply(selected, revision=revision, applied=False)
                except Exception:
                    registry = None
        with self.config.lock, self.repository._coord:
            if self.stopping or self.revision() != revision:
                return warnings
            self.selected_alerts = selected
            self._enabled_channels = self._destination_flags(selected)
            self.registry = registry
            self._apply_retry = revision if registry is None else None
            if registry is not None:
                self._pending_bindings = None
            applied = (self.store.configuration_applied(epochs, apply_epochs=epochs)
                       if registry is not None else {'ledger_committed': not epochs})
            if applied['ledger_committed']:
                self._repair_channels = {c: r for c, r in self._repair_channels.items() if epochs.get(c) != r}
            elif epochs:
                warnings.append('delivery_configuration_apply_failed')
        self.worker.wake()
        return warnings

    @staticmethod
    def apply_local_settings(alerts):
        from vt_lookup import set_api_key, set_cache_ttl_days
        warnings = []
        for setter, value, code in (
            (set_api_key, alerts.get('vt_api_key', ''), 'vt_api_key_apply_failed'),
            (set_cache_ttl_days, alerts.get('vt_cache_ttl_days', 1), 'vt_cache_ttl_apply_failed'),
        ):
            try:
                setter(value)
            except Exception:
                warnings.append(code)
        return warnings

    @staticmethod
    def _teams_test_result(status, reason=None, *, retry_after=None, diagnostic=None):
        return {'status': status, 'reason': reason, 'retry_after': retry_after,
                'diagnostic': normalize_diagnostic(diagnostic)}

    def test_teams(self, expected_revision):
        """One explicit send using saved settings; never enqueue or retry alerts."""
        reply = self._teams_test_result
        if type(expected_revision) is not int or not 0 <= expected_revision < 2**53:
            return reply('not_sent', 'configuration_changed')
        if not self._teams_test_gate.acquire(blocking=False):
            return reply('not_sent', 'test_in_progress', retry_after=30)
        admitted = False
        try:
            with self.config.lock:
                if self.stopping or self.registry is None:
                    return reply('not_sent', 'runtime_unavailable')
                if expected_revision != self.revision():
                    return reply('not_sent', 'configuration_changed')
                if self._pending_bindings is not None:
                    return reply('not_sent', 'adapter_unapplied')
                descriptor = self.registry.descriptors()['teams']
                adapter = self.registry.capture('teams', descriptor['binding_id'], 'Added',
                                                revision=self.revision())
                if not adapter.enabled:
                    return reply('not_sent', 'destination_disabled')
                if not adapter.ready or adapter.error:
                    return reply('not_sent', adapter.error or 'configuration_unavailable')
                remaining = self._teams_test_next - self._teams_test_clock()
                if remaining > 0:
                    return reply('not_sent', 'test_cooldown', retry_after=min(30, math.ceil(remaining)))
                admitted = True
            # Immutable admission snapshot; no config, repository or SQL lock during I/O.
            # Keep the gate until the actual call returns, even if the browser disconnects.
            try:
                outcome = provider_result(adapter.send_test())
            except Exception:
                return reply('failed', 'transport_error')
            return reply('accepted' if outcome['state'] == 'acked' else 'failed',
                         outcome['reason'], diagnostic=outcome.get('diagnostic'))
        finally:
            if admitted:
                self._teams_test_next = self._teams_test_clock() + 30
            self._teams_test_gate.release()

    def claim_admission(self, now):
        with self.config.lock:
            if self.stopping:
                return None
            if self._pending_bindings is not None:
                for descriptor in self._pending_bindings:
                    self.store.claim_next(descriptor, now)
                return None
            if self.registry is None:
                return None
            descriptors = self.registry.descriptors()
            channels = ('teams', 'misp')
            first = self._channel
            self._channel = (first + 1) % 2
            for channel in (channels[first], channels[1 - first]):
                descriptor = descriptors[channel]
                adapter = self.registry.capture(channel, descriptor['binding_id'], 'Added', revision=self.revision())
                claim = self.store.claim_next(adapter.descriptor(), now)
                if claim:
                    adapter = self.registry.capture(channel, claim['binding_id'], claim['action'], revision=self.revision())
                    return claim, adapter
            return None

    def sightings_step(self):
        from mispupdate_code import flush_sightings_step
        from .delivery_types import provider_result
        with self.config.lock:
            if self.stopping or self.registry is None or self._pending_bindings is not None:
                self._sighting_progress = {}
                return {'provider_calls': 0, 'has_more': False}
            descriptor = self.registry.descriptors()['misp']
            adapter = self.registry.capture('misp', descriptor['binding_id'], 'Added', revision=self.revision())
            if self._sighting_progress.get('binding_id') != adapter.binding_id:
                self._sighting_progress = {}
            if not adapter.ready:
                self._sighting_progress = {}
                return {'provider_calls': 0, 'has_more': False}
            progress = deepcopy(self._sighting_progress)
        # Exactly one immutable outbound admission; no config/SQL/state lock.
        outcome = provider_result(flush_sightings_step(adapter, progress))
        self._sighting_progress = deepcopy(outcome['progress']) if outcome['state'] == 'continue' else {}
        return {'provider_calls': outcome['provider_calls'],
                'has_more': outcome['provider_calls'] == 1 and outcome['state'] not in ('blocked', 'failed')}

    def complete(self, snapshot, current):
        active = {ip: sorted(labels) for ip, labels in current.items()}
        with self.config.lock, self.repository._coord:
            if self.stopping:
                return False
            leases = snapshot.target_leases or {}
            if snapshot.force_req is not None:
                leases = snapshot.force_req.get('_target_leases', {})
                valid = (snapshot.force_req.get('_terminal_outcome') != 'failure'
                         and '_target_leases' in snapshot.force_req
                         and all(self.repository.valid(lease) for lease in leases.values()))
                if valid:
                    self.store.cancel_force_positive(self.authority(), getattr(current, 'positive', {}))
            else:
                valid = (snapshot.generation == self.repository.generation
                         and set(leases) == set(self.repository.capture())
                         and all(self.repository.valid(lease) for lease in leases.values()))
                complete = getattr(current, 'complete', self.repository.lookup_runtime is None)
                if self.repository.lookup_runtime is not None:
                    complete = (complete and set(getattr(current, 'target_complete', {})) == set(leases)
                                and all(getattr(current, 'target_complete', {}).values()))
                if valid and self.repository.lookup_runtime is not None:
                    self.repository.lookup_full_progress(complete)
                if valid and complete:
                    if self.repository.lookup_runtime is not None:
                        self.store.rebaseline_absence(self.authority(), active, self.clock(), self.bindings())
                    elif self.store.health_snapshot()['coverage'] != 'covered':
                        self.store.recover_gap(self.authority(), self.projection(), {
                            'active_map': active, 'completed_at': self.clock(), 'bindings': self.bindings()})
                    else:
                        self.store.reconcile_full(self.authority(), active, self.clock(), self.bindings())
                elif valid:
                    # Errors cannot establish new absence, but actual positive
                    # evidence remains safe for cancellation under the full gate.
                    self.store.cancel_force_positive(self.authority(), getattr(current, 'positive', {}))
            self.store.seal_cycle(None)
        if self.registry is None:
            if self._apply_retry == self.revision():
                self.apply_configuration({'alerts': deepcopy(self.selected_alerts), 'config_revision': self.revision()})
            elif self._pending_bindings is None:
                self._attach_registry()
        wake = False
        with self.config.lock, self.repository._coord:
            if (self._repair_channels and self._pending_bindings is None and self.registry is not None
                    and self.registry.revision == self.revision() and not self.stopping
                    and self.store.health_snapshot()['coverage'] == 'covered'):
                applied = self.store.configuration_applied(self._repair_channels, apply_epochs=self._repair_channels)
                if applied['ledger_committed']:
                    self._repair_channels = {}
                    wake = True
        if wake:
            self.worker.wake()
        return valid

    def note_history_failure(self):
        self.store.note_history_failure()

    def stop(self, *, join_seconds=3.0, producers_stopped=True):
        # Fence immediately, even while a lookup producer is blocked in local
        # admission. A worker stop is not proof that source producers retired.
        self.stopping = True
        lookup = self.repository.lookup_runtime
        producers_stopped = producers_stopped and (lookup is None or lookup.status()['stopped'])
        deadline = time.monotonic() + min(3.0, max(0.0, join_seconds))
        result = self.worker.stop(join_seconds=max(0, deadline - time.monotonic()))
        probe_stopped = self._teams_test_gate.acquire(timeout=max(0, deadline - time.monotonic()))
        try:
            result['stopped'] = result['stopped'] and probe_stopped and producers_stopped
            result['in_flight_preserved'] = not result['stopped']
            if result['stopped']:
                self.store.seal_cycle(None)
            result['closed'] = self.store.close(clean=True) if result['stopped'] else False
        finally:
            if probe_stopped:
                self._teams_test_gate.release()
        return result

    def _resend_coordinator(self):
        from .delivery_resend import ResendCoordinator
        with self.config.lock:
            if not hasattr(self, '_resend'):
                self._resend = ResendCoordinator(self)
            return self._resend

    def preview_resend(self, target, channels, expected_revision, *, actor_id):
        return self._resend_coordinator().preview(target, channels, expected_revision, actor_id)

    def resend_target(self, request_id, *, actor_id):
        return self._resend_coordinator().confirm(request_id, actor_id)
