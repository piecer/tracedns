"""Failure/restart guardrails using real application state and temporary storage only."""
from contextlib import contextmanager

import os
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from monitor import raw_history_files as files
from monitor import raw_history_retry as retry
from test_raw_history_retry import entries, fail_write
from test_stage3_core_runtime import app_factory, rows, scan


@pytest.mark.parametrize('change', ['delete', 'readd', 'projection', 'unrelated', 'new-secret'])
def test_only_unchanged_authority_and_now_safe_data_can_replay(tmp_path, monkeypatch, change):
    app = app_factory(tmp_path)
    try:
        wanted = fail_write(app, monkeypatch, ['192.0.2.14'])
        record, = entries(tmp_path)
        original = record.read_bytes()
        if change in ('delete', 'readd'):
            app.service.commit('config', {'domains': []}, expected_revision=0)
            if change == 'readd':
                app.service.commit('config', {'domains': ['test.example']}, expected_revision=1)
        elif change == 'projection':
            app.service.commit('config', {'servers': ['different']}, expected_revision=0)
        elif change == 'new-secret':
            monkeypatch.setattr(app.delivery, 'apply_local_settings', lambda _: [])
            app.service.commit('settings', {'alerts': {'api_key': '192.0.2.14'}}, expected_revision=0)
        else:
            app.service.commit('config', {'interval': 71}, expected_revision=0)
        cfg = app.service.snapshot()
    finally:
        app.delivery.stop()
    second = app_factory(tmp_path, config=cfg)
    try:
        path = tmp_path / 'test.example.json'
        if change == 'unrelated':
            assert path.read_bytes() == wanted and not entries(tmp_path)
        else:
            assert not path.exists() and record.read_bytes() == original
            assert not second.current.get('test.example')
        assert len(rows(second, 'receipt')) == 1
    finally:
        second.delivery.stop()


@pytest.mark.parametrize('retained', [False, True])
def test_delete_warns_when_private_evidence_may_outlive_the_target(tmp_path, monkeypatch, retained):
    app = app_factory(tmp_path)
    try:
        if retained:
            fail_write(app, monkeypatch, ['192.0.2.19'])
        else:
            assert scan(app, monkeypatch, ['192.0.2.19'])[0]
        evidence = {record: record.read_bytes() for record in entries(tmp_path)}
        result = app.service.commit('config', {'domains': []}, expected_revision=0)
        assert ('raw_history_may_be_retained' in result['warnings']) is retained
        assert not (tmp_path / 'test.example.json').exists()
        assert {record: record.read_bytes() for record in entries(tmp_path)} == evidence
    finally:
        app.delivery.stop()


@pytest.mark.parametrize('location', ['name', 'key', 'value', 'ini'])
def test_configured_secret_never_reaches_private_staging(tmp_path, monkeypatch, location):
    from alerts import select_alert_configuration
    fixture = 'fixture-only-sensitive-value'
    name = fixture + '.example' if location == 'name' else 'test.example'
    cfg = {'domains': [name], 'servers': ['fake'], 'alerts': {'api_key': fixture}}
    ini = tmp_path / 'fixture.ini'
    if location == 'ini':
        del cfg['alerts']
        ini.write_text('[global]\napi_key = ' + fixture + '\n')
        monkeypatch.setattr('monitor.delivery_runtime.select_alert_configuration',
                            lambda config, _: select_alert_configuration(config, ini))
    app = app_factory(tmp_path, config=cfg)
    try:
        if location == 'key':
            app.history[name]['meta']['public-' + fixture] = 'other'
        elif location != 'name':
            app.history[name]['meta']['label'] = 'prefix:' + fixture
        fail_write(app, monkeypatch, ['192.0.2.9'])
        assert not (tmp_path / files.DIRECTORY).exists()
        assert app.current[name]['fake']['values'] == ['192.0.2.9']
        assert app.delivery.history_persistence == 'failed'
    finally:
        app.delivery.stop()


def test_privacy_change_between_preparation_and_commit_refuses_before_staging(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    entered, release = threading.Event(), threading.Event()
    original = retry.body_bytes
    errs = []
    def paused(*args):
        body = original(*args)
        entered.set()
        assert release.wait(5)
        return body
    monkeypatch.setattr(retry, 'body_bytes', paused)
    monkeypatch.setattr(app.delivery, 'apply_local_settings', lambda _: [])
    owner = app.repo.capture()['test.example'].target
    def scan_failure():
        try:
            fail_write(app, monkeypatch, ['192.0.2.14'])
        except BaseException as error:
            errs.append(error)
    t = threading.Thread(target=scan_failure)
    try:
        t.start()
        assert entered.wait(4)
        app.service.commit('settings', {'alerts': {'api_key': '192.0.2.14'}}, expected_revision=0)
        assert app.repo.capture()['test.example'].target is owner
        release.set()
        t.join(5)
        assert not t.is_alive() and not errs
        assert not (tmp_path / files.DIRECTORY).exists()
    finally:
        release.set()
        t.join(5)
        app.delivery.stop()


@pytest.mark.parametrize('damage', ['body', 'stage', 'symlink', 'absent-race'])
def test_untrusted_incomplete_or_competing_file_is_left_alone(tmp_path, monkeypatch, damage):
    app = app_factory(tmp_path)
    try:
        fail_write(app, monkeypatch, ['192.0.2.7'])
        record, = entries(tmp_path)
    finally:
        app.delivery.stop()
    path = tmp_path / 'test.example.json'
    outsider = tmp_path / 'operator-file'
    outsider.write_bytes(b'owned elsewhere')
    if damage == 'body':
        body = bytearray(record.read_bytes())
        body[-1] ^= 1
        record.write_bytes(body)
    elif damage == 'stage':
        record = record.rename(record.with_name('part-' + '1' * 32))
    elif damage == 'symlink':
        path.symlink_to(outsider)
    else:
        stage = files.staged
        @contextmanager
        def intervene(fd, body):
            with stage(fd, body) as name:
                path.write_bytes(b'newer')
                yield name
        monkeypatch.setattr(files, 'staged', intervene)
    saved = record.read_bytes()
    app = app_factory(tmp_path)
    try:
        assert record.read_bytes() == saved and outsider.read_bytes() == b'owned elsewhere'
        if damage == 'symlink':
            assert path.is_symlink()
        elif damage == 'absent-race':
            assert path.read_bytes() == b'newer'
        else:
            assert not path.exists()
    finally:
        app.delivery.stop()


def test_uncertain_replace_is_acknowledged_without_touching_the_file(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    path = tmp_path / 'test.example.json'
    fsync = os.fsync
    failed = []
    def fail_primary_dir_once(fd):
        if not failed and path.exists() and os.path.samestat(os.fstat(fd), tmp_path.stat()):
            failed.append(True)
            raise OSError('canonical directory flush')
        return fsync(fd)
    try:
        with monkeypatch.context() as m:
            m.setattr(os, 'fsync', fail_primary_dir_once)
            scan(app, m, ['192.0.2.8'])
        assert failed and app.delivery.history_persistence == 'uncertain' and entries(tmp_path)
        st, body = path.stat(), path.read_bytes()
    finally:
        app.delivery.stop()
    after = app_factory(tmp_path)
    try:
        assert not entries(tmp_path) and path.read_bytes() == body
        assert path.stat().st_ino == st.st_ino and path.stat().st_mtime_ns == st.st_mtime_ns
    finally:
        after.delivery.stop()


@pytest.mark.parametrize('bound', ['count', 'bytes', 'body'])
def test_journal_budget_refuses_new_work_without_evicting_or_blocking_observation(tmp_path, monkeypatch, bound):
    app = app_factory(tmp_path)
    try:
        fail_write(app, monkeypatch, ['192.0.2.3'])
        record, = entries(tmp_path)
        retained = record.read_bytes()
        if bound == 'count':
            monkeypatch.setattr(files, 'MAX_RECORDS', 1)
        elif bound == 'bytes':
            monkeypatch.setattr(files, 'MAX_BYTES', len(retained))
        else:
            app.history['test.example']['meta']['oversize'] = 'z' * (files.MAX_BODY + 1)
        fail_write(app, monkeypatch, ['192.0.2.4'])
        assert entries(tmp_path) == [record] and record.read_bytes() == retained
        assert app.current['test.example']['fake']['values'] == ['192.0.2.4']
        assert len(rows(app, 'receipt')) == 2
    finally:
        app.delivery.stop()


def test_worker_maintenance_restores_without_a_new_lookup_or_delivery(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    try:
        wanted = fail_write(app, monkeypatch, ['192.0.2.7'])
        baseline = rows(app, 'receipt')
        app.delivery.raw_history._next = 0.0
        with patch.object(app.delivery.store, 'record_domain', side_effect=AssertionError('new observation')):
            app.delivery.maintain_delivery(app.clock())
        assert (tmp_path / 'test.example.json').read_bytes() == wanted
        assert rows(app, 'receipt') == baseline and not entries(tmp_path)
    finally:
        app.delivery.stop()


def test_stop_while_syncing_private_stage_does_not_commit_a_receipt(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    stage = files.staged
    @contextmanager
    def stop_after_sync(fd, body):
        with stage(fd, body) as name:
            app.delivery.stopping = True
            yield name
    monkeypatch.setattr(files, 'staged', stop_after_sync)
    try:
        def deny(*a, **kw):
            raise OSError('canonical write failed')
        monkeypatch.setattr(app.repo, 'commit_history', deny)
        assert not scan(app, monkeypatch, ['192.0.2.9'])[0]  # stop also fences full reconciliation
        assert app.delivery.stopping and rows(app, 'receipt')
        assert not entries(tmp_path), 'a stopped producer committed new recovery work'
    finally:
        app.delivery.stop()


def test_damaged_journal_stays_visible_as_a_history_failure_on_restart(tmp_path, monkeypatch):
    app = app_factory(tmp_path)
    try:
        fail_write(app, monkeypatch, ['192.0.2.12'])
        record, = entries(tmp_path)
        record.write_bytes(b'invalid private receipt')
    finally:
        app.delivery.stop()
    app = app_factory(tmp_path)
    try:
        health = app.delivery.store.health_snapshot()
        assert health['last_error'] == 'history_persistence' and health['coverage'] == 'covered'
        assert record.read_bytes() == b'invalid private receipt'
    finally:
        app.delivery.stop()


def test_pending_dht_ticket_does_not_restore_raw_current(tmp_path, monkeypatch):
    from config_manager import domain_storage_name
    from dht_state_helpers import application, scan as dht_scan
    from history_manager import history_file_path
    from test_dht_monitor import observation, target
    obs, key = observation(7)
    domain = target(key)
    app = application(tmp_path, [domain])
    name = domain_storage_name(domain)
    with monkeypatch.context() as m:
        def denied(*args, **kwargs):
            raise OSError('unavailable canonical path')
        m.setattr(app.repo, 'commit_history', denied)
        assert dht_scan(app, obs)[0]
    assert entries(tmp_path)
    lease = app.repo.capture()[name]
    version, _, hist, _ = app.repo.observation_candidate(lease)
    ticket = app.repo.begin_dht(lease, version, hist)
    assert ticket
    app.delivery.stop()
    app = application(tmp_path, [domain], restart=True)
    try:
        assert not Path(history_file_path(tmp_path, name)).exists()
        assert entries(tmp_path) and rows(app, 'dht_state')[0]['pending'] == ticket
    finally:
        app.delivery.stop()
