"""Real worker, bounded publications and the request-time split between views."""
import json
import threading

from http_api.read_source import build_read_views, create_read_model
from monitor.runtime_state import bump_state_version, state_lock
from tests.test_background_read_http import request
from tests.test_read_model import eventually


def read(model, kind, **options):
    handler = request(model)
    getattr(handler, '_handle_' + kind)({'read_mode': ['background'], 'include_vt': ['0'],
                                       **{k: [str(v)] for k, v in options.items()}})
    return handler.status, json.loads(handler.wfile.getvalue())


def test_oversized_ip_generation_does_not_hide_results_and_can_recover():
    current = {'a.test': {'fixture': {'values': ['192.0.2.1'], 'type': 'A', 'ts': 1}}}
    history = {'a.test': {'events': []}}
    model = create_read_model({'domains': ['a.test']}, threading.RLock(), current, history)
    model._max_bytes = 8192
    model.start()
    try:
        eventually(lambda: model.read()[1]['ready'])
        status, old = read(model, 'ips')
        assert status == 200 and old['ips'][0]['ip'] == '192.0.2.1'
        with state_lock():
            current['a.test']['fixture']['ts'] = 2
            history['a.test']['events'] = [{'values': [f'192.0.2.{i}'], 'ts': i} for i in range(2, 202)]
            bump_state_version()
        model.invalidate()
        eventually(lambda: model.read()[1]['version'] == 2 or model.read()[1]['status'] == 'error')
        status, results = read(model, 'results', aggregate=1)
        assert status == 200 and results['results_agg']['a.test']['ts'] == 2
        assert not results['snapshot']['stale'] and 'results' not in results
        assert read(model, 'domain_analysis')[0] == 200
        status, stale = read(model, 'ips')
        assert status == 200 and stale['ips'] == old['ips']
        assert stale['snapshot']['stale'] and stale['snapshot']['error_code'] == 'view_too_large'
        assert stale['snapshot']['source_version'] == old['snapshot']['source_version']
        assert stale['snapshot']['version'] == old['snapshot']['version']
        model.invalidate(hard=True)
        eventually(lambda: model.read()[1]['version'] == 3)
        assert read(model, 'ips')[0] == 422
        assert read(model, 'results', include_raw=1)[0] == 200
        with state_lock():
            history['a.test']['events'].clear()
            bump_state_version()
        model.invalidate()
        eventually(lambda: model.read()[1]['version'] == 4)
        status, recovered = read(model, 'ips')
        assert status == 200 and not recovered['snapshot']['stale']
    finally:
        assert model.close()['remaining'] == 0


def test_valid_positions_do_not_duplicate_rows_or_change_page_order():
    data = build_read_views(({'a.test': {'r': {'type': 'A', 'values': ['bad', '192.0.2.1', '192.0.2.2'],
                                               'ts': 15}}}, {}, []))
    assert 'valid_ips' not in data
    assert data['valid_ip_positions'] == [1, 2]
    from types import SimpleNamespace
    model = SimpleNamespace(read=lambda: (data, {'ready': True}))
    status, page = read(model, 'ips', valid_only=1, offset=1, limit=1)
    assert status == 200 and page['ips_total_count'] == 2
    assert [r['ip'] for r in page['ips']] == ['192.0.2.2']


def test_raw_does_not_displace_a_fitting_summary_and_byte_limits_are_exact():
    from http_api.view_budget import partition
    views = build_read_views(({'x.test': {'r': {'type': 'A', 'values': ['192.0.2.1']}}}, {}, []))
    views['results']['results']['x.test']['r']['evidence'] = '한😀' * 20
    full = partition(views, None, 100000, 1, 1, 1)
    sizes = {name: p.size for name, p in full.parts.items()}
    exact = len(json.dumps({name: p.data for name, p in full.parts.items()}, allow_nan=False).encode())
    assert exact == sum(sizes.values())
    for limit in (exact + 1, exact, exact - 1):
        bundle = partition(views, full, limit, 2, 2, 2)
        assert sum(p.size for p in bundle.parts.values()) <= limit
        assert bundle.parts['results'].version == 2
        raw, _ = bundle.select('results', {'version': 2}, raw=True)
        assert (raw is not None) == (limit >= exact)
    views['results']['results']['x.test']['r']['evidence'] = 'x' * 100000
    bundle = partition(views, full, exact, 3, 3, 3)
    assert bundle.select('results', {'version': 3}, raw=True)[0] is None
    assert set(bundle.parts) == {'results', 'ips', 'domains'}


def test_optional_small_raw_cannot_crowd_out_its_own_required_list():
    from http_api.view_budget import partition
    views = build_read_views(({}, {}, []))
    views['results']['results_agg']['name'] = {'values': ['x' * 1800]}
    views['result_keys'] = ['name']
    full = partition(views, None, 10000, 1, 1, 1)
    listings = sum(p.size for key, p in full.parts.items() if key != 'raw')
    assert set(partition(views, None, listings, 1, 1, 1).parts) == {'results', 'ips', 'domains'}


def test_optional_raw_never_displaces_a_fitting_retained_list_across_generations():
    from http_api.view_budget import partition

    def views():
        return build_read_views(({'a.test': {'r': {'type': 'A', 'values': ['192.0.2.1'], 'ts': 1}}}, {}, []))

    first = partition(views(), None, 10000, 'first', 1, 10)
    limit = sum(part.size for part in first.parts.values())
    large = views()
    large['ips'] *= 100
    second = partition(large, first, limit, 'second', 2, 20)
    assert second.parts['ips'] is first.parts['ips'] and second.parts['raw'].version == 2
    for padding in (limit, 0):
        changed = views()
        changed['ips'] *= 100
        changed['results']['results_agg']['a.test']['ts'] = 10
        if padding:
            changed['results']['results']['a.test']['r']['evidence'] = 'x' * padding
        third = partition(changed, second, limit, 'third', 3, 30)
        data, meta = third.select('ips', {'version': 3})
        assert data == first.parts['ips'].data
        assert meta['stale'] and (meta['version'], meta['source_version'], meta['generated_at']) == (1, 'first', 10)
        assert third.parts['results'].version == 3 and 'raw' not in third.parts
        recovered = partition(views(), third, limit, 'fourth', 4, 40)
        assert recovered.parts.keys() == first.parts.keys()
        assert all(part.version == 4 for part in recovered.parts.values())
