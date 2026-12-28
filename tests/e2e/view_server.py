"""Owned synthetic targets + real prepared reads/delivery store; no providers."""
import argparse
import json
import signal
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from http_server import ThreadingHTTPServer, make_handler
from security.store import SecurityStore
from monitor.delivery_store import DeliveryStore

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_delivery_frontend_fixture import delivery_fixture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--delivery', choices=['acked', 'disabled', 'noowner', 'degraded', 'overflow'], default='acked')
    parser.add_argument('--rows', type=int, default=12)
    parser.add_argument('--documentation', action='store_true')
    parser.add_argument('--dns-answers', action='store_true')
    parser.add_argument('--duplicates', action='store_true')
    parser.add_argument('--a-evidence', action='store_true')
    args = parser.parse_args()
    if args.documentation and not 1 <= args.rows <= 250:
        parser.error('documentation fixture requires 1..250 reserved example IPs')
    with tempfile.TemporaryDirectory(prefix='tracedns-view-e2e-') as temp:
        root = Path(temp)
        auth = SecurityStore(root / 'private' / 'auth.db', create=True)
        auth.bootstrap('admin', 'test-admin-password')
        if args.delivery == 'disabled':
            delivery = DeliveryStore(root / 'delivery')
            assert delivery.bootstrap({}, {}, {'valid': True, 'revision': 1, 'signature': 'fixture'})['ready']
        else:
            delivery = delivery_fixture(root / 'delivery', args.delivery)
        current = {f'target-{i:03}.test': {'fixture': {
            'type': 'A', 'values': [f'192.0.2.{i + 1}' if args.documentation else f'11.0.{i // 250}.{i % 250 + 1}'], 'ts': int(time.time())}}
            for i in range(args.rows)}
        history = {}
        if args.a_evidence:
            from models import Snapshot
            from monitor.engine import _history_snapshot
            name = 'target-001.test'
            old = Snapshot('A', ['192.0.2.11'], ts=10, a_decode='fixture_subset')
            changed = Snapshot('A', ['192.0.2.8'], ts=20, a_decode='fixture_subset',
                               raw_a_values=['192.0.2.3', '192.0.2.9'], raw_a_ts=20)
            current[name] = {
                'fixture': dict(changed.to_dict(), raw_a_values=['192.0.2.1', '192.0.2.9'], raw_a_ts=30),
                'large': Snapshot('A', [], ts=20, a_decode='fixture_subset', raw_a_ts=30,
                                  raw_a_omitted=True, raw_a_count=257).to_dict(),
                'empty': Snapshot('A', [], ts=20, a_decode='fixture_subset', raw_a_ts=30, raw_a_values=[]).to_dict(),
            }
            history[name] = {'current': current[name], 'events': [{'ts': 20, 'server': 'fixture', 'type': 'A',
                             'old': _history_snapshot(old), 'new': _history_snapshot(changed)}]}
            current['123.test'] = {'a-fixture': changed.to_dict()}
            current['2'] = {'neighbor': Snapshot('A', ['192.0.2.55'], ts=21).to_dict()}
            current['mixed.test'] = {'a-fixture': changed.to_dict(), 'txt-fixture': Snapshot(
                'TXT', ['fixture-txt', '192.0.2.99'], ts=21, decoded_ips=['192.0.2.17']).to_dict()}
        domains: list[str | dict] = list(current)
        if args.duplicates:
            domains.extend([{'name': 'App.test', 'type': 'A'}, {'name': 'app.test', 'type': 'TXT'}])
        if args.dns_answers:
            for name, kind, values in [('v6.test', 'AAAA', ['2001:db8::5']), ('text.test', 'TXT', ['v=spf1 -all']),
                                       ('zero.test', 'AAAA', [])]:
                current[name] = {'fixture': {'type': kind, 'values': values, 'ts': 20}}
                domains.append({'name': name, 'type': kind})
        config = {'domains': domains, 'servers': ['127.0.0.1'], 'interval': 60, 'alerts': {}}
        handler = make_handler(config, threading.RLock(), '', str(root), current, history,
                               security_store=auth, insecure_http=True,
                               delivery_health=(lambda **kwargs: delivery.health_snapshot()) if delivery else None)
        class LegacyHealthHandler(handler):
            def do_GET(self):
                # The real store exposes legacy health; explicitly emulate that
                # server's ignored selector, not an impossible extended DTO.
                path = urlsplit(self.path).path
                if path == '/delivery-health':
                    self.path = path
                super().do_GET()
        server = ThreadingHTTPServer(('127.0.0.1', 0), LegacyHealthHandler)
        signal.signal(signal.SIGTERM, lambda *args: threading.Thread(target=server.shutdown).start())
        print(json.dumps({'port': server.server_port}), flush=True)
        try:
            server.serve_forever()
        finally:
            server.server_close()
            if delivery:
                delivery.close(clean=True)


if __name__ == '__main__':
    main()
