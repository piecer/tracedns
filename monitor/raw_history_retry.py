"""Optional redo of a failed canonical save, never a fresh observation or delivery."""
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import hashlib
import json
import os
import re
import threading
import time
import uuid

from history_manager import history_document, history_file_path
from . import raw_history_files as files
from . import raw_history_versions as versions
from .raw_history_policy import admit, admit_body, body_bytes, check_time, secret_view
from .runtime_state import bump_state_version, clone_current_results, state_lock


_CONFIRM_ONLY = object()  # never equals an absence or an authenticated predecessor


@dataclass(frozen=True)
class _Attempt:
    predecessor: object
    version: int
    revision: int


@contextmanager
def _timed(lock, deadline):
    if not lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
        raise TimeoutError('history lock budget')
    try:
        check_time(deadline)
        yield
    finally:
        lock.release()


class RawHistoryRetry:
    # Cooperative budgets; kernel I/O already in progress is not preempted.
    PREPARE_SECONDS = 0.25
    START_SECONDS = 1.0
    PASS_RECORDS = 4
    INTERVAL = 30.0

    def __init__(self, runtime, directory, ini_path):
        self.runtime = runtime
        self.repo = runtime.repository
        self.config = runtime.config
        self.directory = directory
        self.ini_path = ini_path
        self._pins = threading.BoundedSemaphore(4)
        self._busy = threading.Lock()
        self._pending = True
        self._after = ''
        self._next = 0.0
        self._startup_records = None  # unknown, or a bounded set of exact filenames
        self._installed = {}  # record -> (digest, directory_confirmed); never permission to rewrite
        self._archives = set()  # authenticated, non-replayable evidence, at most MAX_RECORDS

    @property
    def may_retain(self):
        # A coarse, lock-free warning: target deletion revokes replay, not evidence custody.
        return self._pending or bool(self._archives)

    def _allowed(self):
        cfg = self.config.raw
        return not (self.runtime.stopping or self.repo.producer_stopping or
                    cfg.get('_raw_history_session_only') or cfg.get('_raw_history_storage_unknown'))

    @staticmethod
    def _supported(lease):
        return lease is not None and (lease.target.definition.type == 'DHT' or '[dht:' not in lease.name.lower())

    def _valid(self, lease, version, revision, deadline, eligible=None):
        with _timed(state_lock(), deadline):
            return (self._allowed() and self._supported(lease) and self.runtime.revision() == revision
                    and self.repo.valid(lease) and lease.target.version == version
                    and (eligible is None or eligible()))

    @contextmanager
    def _guard(self, deadline, source_ok, *, publish=False, hydrate=False):
        # Keep privacy consent across the actual write. Recheck source under the
        # owners at publication. File reads, hashing and all fsyncs stay outside.
        with _timed(self.config.lock, deadline), (_timed(self.repo._coord, deadline) if publish else nullcontext()):
            if not source_ok():
                raise ValueError('history source changed')
            with _timed(state_lock(), deadline) if hydrate else nullcontext():
                yield

    @contextmanager
    def pin(self, lease, version):
        """Common success path: one bounded open/stat, no body copy, SQL or journal write."""
        if not self._supported(lease) or not self._allowed() or not self._pins.acquire(blocking=False):
            yield None
            return
        before = None
        try:
            try:
                revision = self.runtime.revision()
                before = files.open_predecessor(history_file_path(self.directory, lease.name))
                ticket = _Attempt(before, version, revision)
            except (OSError, ValueError, AttributeError):
                ticket = None
            yield ticket
        finally:
            try:
                files.close_predecessor(before)
            finally:
                self._pins.release()

    def _record_id(self, key, lease, revision, operation=None, signed=None):
        if self.runtime._source_refresh_pending:
            return None
        signature = self.runtime.signature(lease)
        source = self.runtime.store.history_source(lease.name, signature, revision, signed=signed)
        if source is None or (operation is not None and source[1] != operation):
            return None
        return files.mac(key, b'raw-history-source-v1', files.packed([lease.name, signature, *source])).hex() + '.rec'

    @staticmethod
    def _unsigned(doc):
        # Also withhold mixed/legacy signed evidence under an ordinary label.
        return (not any(k in doc['meta'] for k in ('dht_state', 'dht_observation'))
                and all(p != 'DHT' and type(s) is dict and s.get('type') != 'DHT' and 'dht_record' not in s
                        for p, s in doc['current'].items()))

    def _signed_proof(self, lease, doc, finished):
        if lease.target.definition.type != 'DHT':
            if finished is not None or not self._unsigned(doc):
                raise ValueError('mixed signed evidence')
            return None
        # Only the actual, successful finish→accept path supplies this token. The journal
        # cannot substitute an unbound last-good value or grant new signed-record authority.
        if (type(finished) is not str or re.fullmatch('[0-9a-f]{32}', finished) is None
                or doc['meta'].get('dht_observation', {}).get('confirmed_in_this_run') is not True
                or set(doc['current']) != {'DHT'}):
            raise ValueError('no fresh signed source')
        from .dht_support import checkpoint, restore_checkpoint
        signed = checkpoint(doc)
        state, snapshot = restore_checkpoint(lease.target.definition, signed)
        if snapshot is None or state != signed['state'] or snapshot.to_dict() != doc['current']['DHT']:
            raise ValueError('signed source mismatch')
        return signed

    def remember(self, lease, ticket, history, eligible, operation, finished_dht):
        if ticket is None or not self._busy.acquire(blocking=False):
            return False
        try:
            deadline = time.monotonic() + self.PREPARE_SECONDS
            with _timed(self.config.lock, deadline):
                if not self._valid(lease, ticket.version, ticket.revision, deadline, eligible):
                    return False
                selected = self.runtime.selected_alerts
                secrets = secret_view(self.config.raw, selected, deadline, self.ini_path)
            doc = history_document(history)
            admit(lease.name, doc, secrets, deadline)  # includes all keys and the raw target name
            if finished_dht is not None and operation is None:
                return False
            signed = self._signed_proof(lease, doc, finished_dht)
            body = body_bytes(doc, deadline)
            admit_body(body, secrets, deadline)
            before = files.proof(ticket.predecessor)
            with _timed(self.config.lock, deadline), _timed(self.repo._coord, deadline):
                if (self.runtime.selected_alerts is not selected or
                        not self._valid(lease, ticket.version, ticket.revision, deadline, eligible)):
                    return False
                key = self.runtime.store.binding_key(blocking=False)
                record = self._record_id(key, lease, ticket.revision, operation, signed) if key else None
                if record is None:
                    return False
                if lease.target.raw_history_owner is None:
                    lease.target.raw_history_owner = uuid.uuid4().hex
                owner = lease.target.raw_history_owner

            def permit():
                return (self.runtime.selected_alerts is selected and
                        self._valid(lease, ticket.version, ticket.revision, deadline, eligible))

            def source_ok():
                return self._record_id(key, lease, ticket.revision, operation, signed) == record

            def admit_old(header, data):
                # Retaining an older primary is another plaintext write. Never
                # inherit consent from the earlier version or from the new body.
                old = json.loads(data)
                admit(header[0], old, secrets, deadline)
                admit_body(data, secrets, deadline)
                return self._unsigned(old)

            check_time(deadline)
            header = [lease.name, before, owner, ticket.version, finished_dht]
            with files.vault(self.directory, key, create=True) as (_, fd):
                self._pending = True
                return versions.append(fd, key, record, header, body, permit,
                    publish_guard=lambda: self._guard(deadline, source_ok, publish=True),
                    write_guard=lambda: self._guard(deadline, source_ok), admit_old=admit_old)
        except (OSError, ValueError, TypeError, OverflowError, RecursionError, AttributeError, ImportError):
            return False  # never change the primary failure or expose raw diagnostic text
        finally:
            self._busy.release()

    def _replay(self, root, fd, key, record, deadline):
        header, body = files.read_record(fd, key, record)
        if (type(header) is list and len(header) == 3 and header[0] == 'retained-v1'
                and type(header[1]) is str and re.fullmatch(r'[0-9a-f]{64}\.rec', header[1])
                and type(header[2]) is list and len(header[2]) == 5 and header[2][4] is None
                and versions.retained_name(key, header) == record):
            self._archives.add(record)
            return False  # evidence for the operator, never a grant to write old bytes
        # read_record authenticated both the filename and contents. A subsequent
        # record with the same source but different version/body is not this ACK.
        tag = hashlib.sha256(files.packed(header) + b'\n' + body).digest()
        installed = self._installed.get(record)
        if installed == (tag, True):
            return self._ack(fd, record)
        if installed is None and len(self._installed) >= files.MAX_RECORDS:
            return False
        confirm_only = installed == (tag, False)
        name, before, owner, version, finished = header
        if type(owner) is not str or not re.fullmatch('[0-9a-f]{32}', owner) or type(version) is not int or version < 0:
            raise ValueError('invalid history owner')
        doc = json.loads(body)
        with _timed(self.config.lock, deadline):
            revision, selected = self.runtime.revision(), self.runtime.selected_alerts
            secrets = secret_view(self.config.raw, selected, deadline, self.ini_path)
        admit(name, doc, secrets, deadline)
        admit_body(body, secrets, deadline)
        with _timed(self.repo._coord, deadline), _timed(state_lock(), deadline):
            lease = self.repo.existing_lease(name)
            if not self._supported(lease):
                return False
            start_version = lease.target.version
        signed = self._signed_proof(lease, doc, finished)
        current = clone_current_results({name: doc['current']})[name]
        dest = os.path.basename(history_file_path(self.directory, name))
        def permit():
            return (self._valid(lease, start_version, revision, deadline) and self.runtime.selected_alerts is selected
                    and (confirm_only or start_version == 0 or
                         (lease.target.raw_history_owner == owner and start_version == version))
                    and (signed is None or (lease.current.get('DHT') == doc['current']['DHT'] and
                         lease.history.get('meta', {}).get('dht_state') == signed['state'])))

        def source_ok():
            return self._record_id(key, lease, revision, signed=signed) == record

        def on_installed():
            # The namespace switch and cache publication share one lease/version
            # boundary. No SQL, lookup or new delivery operation here.
            if start_version == 0 and not confirm_only:
                lease.history.clear()
                lease.history.update(doc)
                lease.current.clear()
                lease.current.update(current)
                lease.target.version += 1
                bump_state_version()
            self._installed[record] = (tag, False)

        with _timed(self.config.lock, deadline), _timed(self.repo._coord, deadline):
            if not permit() or not source_ok():
                return False
        if not files.restore(root, fd, dest, _CONFIRM_ONLY if confirm_only else before, body, permit,
                record=record, write_guard=lambda: self._guard(deadline, source_ok),
                publish_guard=lambda: self._guard(deadline, source_ok, publish=True, hydrate=True),
                on_installed=on_installed):
            return False
        self._installed[record] = (tag, True)
        return self._ack(fd, record)

    def _ack(self, fd, record):
        os.unlink(record, dir_fd=fd)
        os.fsync(fd)
        self._installed.pop(record, None)
        return True

    def before_observation(self, lease):
        """If startup stopped early, try this exact source before copying old history."""
        if (not self._allowed() or not self._pending or self._startup_records == frozenset()
                or not self._supported(lease) or lease.target.version != 0):
            return
        deadline = time.monotonic() + self.PREPARE_SECONDS
        try:
            key = self.runtime.store.binding_key(blocking=False)
            if not key:
                return
            with _timed(self.config.lock, deadline), _timed(self.repo._coord, deadline):
                record = self._record_id(key, lease, self.runtime.revision())
            if not record or (self._startup_records is not None and record not in self._startup_records):
                return  # no waiting for another target's receipt or replay
            with _timed(self._busy, deadline), files.vault(self.directory, key) as (root, fd):
                if lease.target.version != 0:
                    return
                # Same durability barrier as the startup scan, but do not replay other records.
                os.stat(record, dir_fd=fd, follow_symlinks=False)
                os.fsync(fd)
                os.fsync(root)
                self._replay(root, fd, key, record, deadline)
                if self._startup_records is not None:
                    self._startup_records = self._startup_records - {record}
        except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, AttributeError):
            return  # best effort; ordinary monitoring must remain available

    def recover(self, *, startup=False):
        now = time.monotonic()
        if not self._allowed() or not self._pending or (not startup and now < self._next):
            return
        if not self._busy.acquire(blocking=False):
            return
        try:
            self._next = now + self.INTERVAL
            deadline = now + (self.START_SECONDS if startup else self.PREPARE_SECONDS)
            key = self.runtime.store.binding_key(blocking=False)
            if key is None:
                return
            try:
                with files.vault(self.directory, key) as (root, fd):
                    records, count, _ = files.inventory(fd)
                    if len(records) > files.MAX_RECORDS:
                        raise ValueError('too many receipts')
                    self._archives.intersection_update(records)
                    if startup:
                        self._startup_records = frozenset(records)
                    self._installed = {r: tag for r, tag in self._installed.items() if r in records}
                    if records:
                        # Resolve an earlier directory-fsync uncertainty before using any receipt.
                        os.fsync(fd)
                        os.fsync(root)
                    todo = [r for r in records if r not in self._archives]
                    ordered = [r for r in todo if r > self._after] + [r for r in todo if r <= self._after]
                    done = 0
                    for record in ordered[:files.MAX_RECORDS if startup else self.PASS_RECORDS]:
                        if time.monotonic() >= deadline:
                            break
                        self._after = record
                        try:
                            done += bool(self._replay(root, fd, key, record, deadline))
                        except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
                            continue  # one bad receipt cannot suppress another domain's recovery
                    # A successful restore may remove both a receipt and its interrupted
                    # stage. Never count a retained archive as an unresolved write.
                    if done:
                        records, count, _ = files.inventory(fd)
                    remaining = set(records) - self._archives
                    self._pending = bool(remaining) or count != len(records)
                    if self._startup_records is not None:
                        self._startup_records = self._startup_records.intersection(remaining)
                    if self._pending:
                        self.runtime.store.note_history_failure(blocking=False)
            except files.NoJournal:
                # Absence of the optional journal is the usual startup path.
                self._pending = False
                self._startup_records = frozenset()
        except (OSError, ValueError, TypeError, AttributeError, ImportError):
            self.runtime.store.note_history_failure(blocking=False)
        finally:
            self._busy.release()
