"""Teams batch splitting, wire length and creation-time rendering."""
import json

from monitor.delivery_adapters import encode_body
from test_delivery_review_components import AUTH, TEAMS, bindings, close, make_components, observation, rows, worker


def test_long_ascii_real_renderer_splits_complete_prefix(tmp_path):
    store, reg, transport, clock = make_components(tmp_path, config=TEAMS)
    ips = ['192.0.2.' + str(i) for i in range(1, 31)]
    try:
        assert store.record_domain(observation(ips, label='a' * 1000), AUTH, bindings(reg))['admitted_receipts'] == 30
        assert store.seal_cycle(None)['ledger_committed']
        batches = [json.loads(row['payload']) for row in rows(store, 'batch')]
        assert len(batches) > 1
        assert sorted(e[0] for b in batches for e in b['entries']) == sorted(ips)
        value = worker(store, reg, clock)
        assert value.run_pass()['provider_calls'] == len(batches)
        health = store.health_snapshot()
        assert health is not None and health['acked_total'] == 30
        assert all(len(call['data']) <= 24 * 1024 for call in transport.calls)
        assert not rows(store, 'receipt')
        assert value.stop()['stopped']
    finally:
        close(store)


def test_unicode_fitting_body_is_one_exact_wire_batch(tmp_path):
    store, reg, transport, clock = make_components(tmp_path, config=TEAMS)
    ips = ['192.0.2.' + str(i) for i in range(1, 21)]
    try:
        assert store.record_domain(observation(ips, label='雪' * 300), AUTH, bindings(reg))['admitted_receipts'] == 20
        assert store.seal_cycle(None)['ledger_committed']
        batches = rows(store, 'batch')
        assert len(batches) == 1
        body = json.loads(batches[0]['payload'])['body']
        value = worker(store, reg, clock)
        assert value.run_pass()['provider_calls'] == 1
        assert transport.calls[0]['data'] == encode_body(body)
        assert len(transport.calls[0]['data']) <= 24 * 1024
        health = store.health_snapshot()
        assert health is not None and health['acked_total'] == 20
        assert value.stop()['stopped']
    finally:
        close(store)


def test_seal_uses_persisted_created_not_wall_clock(tmp_path):
    from datetime import datetime
    store, reg, _, _ = make_components(tmp_path, config=TEAMS)
    try:
        store.record_domain(observation(['192.0.2.1'], now=100), AUTH, bindings(reg))
        assert store.seal_cycle(None)['ledger_committed']
        body = json.loads(rows(store, 'batch')[0]['payload'])['body']
        expected = datetime.fromtimestamp(100).astimezone().strftime('%Y-%m-%d %H:%M:%S')
        assert 'Time (Local): ' + expected in body['text']
    finally:
        close(store)
