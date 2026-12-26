"""Mutable, loopback-only ENS text source shared by pytest and the browser worker."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import find_spec
import json
import os
from pathlib import Path
import sys
import threading
from unittest.mock import patch


# Independent alpha.eth wire identity from test_ens_watch_rpc.
NODE = bytes.fromhex('f03ed2dad887771c484b749e449a053ba4de52bd0f259fc50f8ffd5c6c5f5aaf')


class RecordSource:
    def __init__(self):
        self.url = 'http://127.0.0.1:1'
        self.raw = '::100:7f'
        self.requests = []
        self.reads = []
        self.entered = threading.Event()
        self.release = threading.Event()
        self.release.set()

    def text(self, path, key):
        self.reads.append((path, key))
        self.entered.set()
        assert self.release.wait(10), 'test did not release the pending record'
        return self.raw() if callable(self.raw) else self.raw

    def without_web3(self, url, name, key, **kwargs):
        from ens_query import EnsQueryError
        assert name == 'alpha.eth' and (url == self.url or url.startswith(self.url + '/'))
        self.requests.append('text')
        value = self.text(url[len(self.url):] or '/', key)
        if value is None:
            raise EnsQueryError('resolver_text_failed', 'fixture provider failure')
        return value


@contextmanager
def record_source():
    source = RecordSource()
    if find_spec('web3') is None:
        # Keep HTTP, collection, persistence and UI assertions in the base profile.
        with patch('monitor.collect.fetch_ens_text_record', source.without_web3), \
                patch('http_api_handlers.fetch_ens_text_record', source.without_web3):
            yield source
        return

    from web3 import Web3
    codec = Web3().codec

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            method = req['method']
            source.requests.append(method)
            response = {'jsonrpc': '2.0', 'id': req['id']}
            if method == 'eth_call':
                data = req['params'][0]['data']
                args = bytes.fromhex(data[10:])
                if data[:10] == '0x0178b8bf' and args == NODE:
                    value = codec.encode(['address'], ['0x' + '12' * 20])
                elif data[:10] == '0x59d1d43c' and args[:32] == NODE:
                    _, key = codec.decode(['bytes32', 'string'], args)
                    raw = source.text(self.path, key)
                    value = None if raw is None else codec.encode(['string'], [raw])
                else:
                    return self.send_error(400, 'unexpected ENS call')
                if value is None:
                    response['error'] = {'code': -32000, 'message': 'fixture provider failure'}
                else:
                    response['result'] = '0x' + value.hex()
            else:
                responses = {'web3_clientVersion': 'local', 'eth_chainId': '0x1',
                             'eth_getCode': '0x01', 'eth_blockNumber': '0x1234'}
                if method not in responses:
                    return self.send_error(400, 'unexpected method')
                response['result'] = responses[method]
            body = json.dumps(response).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as rpc:
        source.url = f'http://127.0.0.1:{rpc.server_port}'
        thread = threading.Thread(target=rpc.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield source
        finally:
            source.release.set()
            rpc.shutdown()
            thread.join(5)
            assert not thread.is_alive()


def browser_server():
    root = Path(sys.argv[1]).resolve()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    os.chdir(root)
    from security.store import SecurityStore
    import dns_monitor

    def local_only(event, args):
        if event in ('socket.connect', 'socket.sendto'):
            target = args[-1]
            if isinstance(target, tuple) and target[0] not in ('127.0.0.1', '::1'):
                raise AssertionError('non-loopback destination in ENS fixture')

    sys.addaudithook(local_only)
    db = root / 'auth.sqlite'
    SecurityStore(db, create=True).bootstrap('admin', 'test-admin-password')

    class AnnouncedServer(dns_monitor.ThreadingHTTPServer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            print(json.dumps({'port': self.server_port}), flush=True)

    dns_monitor.ThreadingHTTPServer = AnnouncedServer
    with record_source() as source:
        source.raw = lambda: '::808:808' if (root / 'candidate').exists() else '::100:7f'
        config = root / 'config.json'
        config.write_text(json.dumps({'domains': [], 'servers': [], 'ens_rpc_url': source.url,
                                      'interval': 3600, 'alerts': {}}))
        sys.argv = ['dns_monitor.py', '--config', str(config), '--security-db', str(db),
                    '--http-host', '127.0.0.1', '--http-port', '0', '--insecure-http']
        dns_monitor.main()


if __name__ == '__main__':
    browser_server()
