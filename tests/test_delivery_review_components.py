"""Shared registry, store and worker fixtures with an in-memory transport."""
import json
import sqlite3
import threading
import uuid

from alerts import render_teams_body
from monitor.delivery_adapters import DestinationRegistry, encode_body
from monitor.delivery_store import DeliveryStore
from monitor.delivery_worker import DeliveryWorker

AUTH = {'valid': True, 'revision': 1, 'signature': 'configured-v1'}
MISP = {'misp_url': 'https://misp.invalid', 'api_key': 'fixture-key',
        'push_event_id': '1', 'misp_remove_on_absent': True}
TEAMS = {'teams_webhook': 'https://teams.invalid/fixture'}


def attr(ip, ident='1'):
    return {'id': ident, 'event_id': '1', 'type': 'ip-src', 'value': ip}


class Response:
    def __init__(self, payload=None, status=200):
        self.status_code = status
        self.headers = {}
        self.raw = encode_body(payload or {})

    def iter_content(self, chunk_size):
        yield self.raw

    def close(self):
        pass


class Transport:
    def __init__(self, attrs=(), callback=None):
        self.attrs = list(attrs)
        self.calls = []
        self.callback = callback

    def request(self, method, url, **kwargs):
        self.calls.append({'method': method, 'url': url, **kwargs})
        if self.callback:
            response = self.callback(method, url, kwargs)
            if response is not None:
                return response
        if 'teams.invalid' in url:
            return Response()
        if '/events/view/' in url:
            return Response({'Event': {'id': '1', 'Attribute': self.attrs}})
        if '/attributes/delete/' in url:
            ident = url.rsplit('/', 1)[1]
            if not any(a['id'] == ident for a in self.attrs):
                return Response({}, 404)
            self.attrs = [a for a in self.attrs if a['id'] != ident]
            return Response({'success': True})
        if '/attributes/add/' in url:
            data = json.loads(kwargs['data'])
            added = attr(data['value'], str(len(self.attrs) + 100))
            self.attrs.append(added)
            return Response({'Attribute': added})
        if '/sightings/add/' in url:
            return Response({'Sighting': {'id': '10', 'event_id': '1',
                'attribute_id': url.rsplit('/', 1)[1], 'type': '0'}})
        raise AssertionError('unrecognized fake transport path')


def observation(ips, target='example.test', label='example.test', now=100, **extra):
    return {'target': target, 'managed_ips': list(ips), 'before_ips': [],
            'projection_signature': 'dns-v1', 'source_operation_id': uuid.uuid4().hex,
            'cycle_id': 'cycle', 'observed_at': now, 'label': label,
            'source_type': 'A', **extra}


def projection(ips=()):
    return {'example.test': {'ips': list(ips), 'signature': 'dns-v1', 'label': 'example.test'}}


def render(entries, action, created):
    return render_teams_body(action, entries, {'created': created})


def rows(store, table):
    path = store.path if isinstance(store, DeliveryStore) else store / 'delivery.sqlite'
    with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute('SELECT * FROM ' + table)]


def registry(store, transport, config):
    value = DestinationRegistry(store.binding_key(), transport=transport)
    value.apply(config, revision=1)
    return value


def make_components(path, *, config=None, transport=None, renderer=render, limits=None, grace=None, now=100):
    clock = [now]
    store = DeliveryStore(path, clock=lambda: clock[0], render=renderer, limits=limits)
    assert store.bootstrap(projection(), grace or {}, AUTH)['ready']
    transport = transport or Transport()
    reg = registry(store, transport, MISP if config is None else config)
    return store, reg, transport, clock


def bindings(reg):
    return list(reg.descriptors().values())


def worker(store, reg, clock, **kwargs):
    gate = threading.RLock()

    def admit(now):
        with gate:
            for channel, descriptor in reg.descriptors().items():
                adapter = reg.capture(channel, descriptor['binding_id'], 'Added', revision=reg.revision)
                claim = store.claim_next(adapter.descriptor(), now)
                if claim:
                    return claim, adapter
        return None

    return DeliveryWorker(store, claim_admission=admit, clock=lambda: clock[0], **kwargs)


def close(store, value=None):
    if value:
        assert value.stop()['stopped']
    assert store.close(clean=True)
