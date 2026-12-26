"""Black-box tests for the read-only research report producer."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

FIXTURE = Path(__file__).parent / 'fixtures/research'
DOMAIN = 'domain,c2_method,first_seen,status,notes'
IP = 'ip,port,role,first_seen,status,notes'
HEADERS = [
    DOMAIN, 'domain,c2_method,observed,status,notes', 'domain,role,first_seen,status,notes',
    'domain,role,registered,description', 'domain,type,first_seen,source,notes',
    'domain,type,first_seen,status,notes', 'ip,asn,role,first_seen,notes',
    'ip,port,asn,org,country,role,first_seen,notes', 'ip,port,role,asn_org,country,first_seen,status,notes',
    IP, 'ip,port,role,hosting,first_seen,status,notes', 'ip,port,role,hosting,observed,status,notes',
    'ip,port,type,asn,org,country,first_seen,status,notes', 'ip,role,hosting,description',
    'server_num,label,ip,port,provider,asn,cc',
]


def run(root, *opts):
    return subprocess.run([sys.executable, '-m', 'tracedns.research_iocs', '--root', root,
                           '--revision', 'new', *opts], cwd=FIXTURE.parents[2], capture_output=True, timeout=12)


def report(root, *opts):
    result = run(root, *opts)
    assert result.returncode == 0 and not result.stderr, result.stderr
    assert b'private-' not in result.stdout and result.stdout.endswith(b'\n')
    parsed = json.loads(result.stdout)
    assert parsed['version'] == 'research-evidence/v1'
    assert result.stdout == (json.dumps(parsed, sort_keys=True, separators=(',', ':')) + '\n').encode()
    return parsed


def put(root, content, name='domains.csv', family='sample'):
    file = root / family / 'iocs' / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(content if isinstance(content, bytes) else content.encode())
    return file


def test_no_baseline_is_not_zero_and_does_not_promote_services():
    doc = report(FIXTURE)
    assert doc['current'] == 'new' and doc['previous'] is None
    assert doc['summary']['changes'] is None and doc['snapshots'] is None
    assert {f['reason'] for f in doc['files']} == {'no_baseline'}
    rows = doc['rows']
    assert len(rows) == 11
    assert rows[0]['value'] == 'cover.test' and rows[0]['method'] == 'connectivity_check'
    assert rows[0]['role'] is None and rows[0]['date'] == '2025-12'
    assert rows[1]['value'] is None and rows[1]['issue'] == 'masked'
    assert rows[5]['ports'] == [80, 443] and rows[5]['role'] == 'stun'
    assert rows[6]['role'] == 'resolver' and rows[6]['port_kind'] == 'description' and not rows[6]['ports']
    assert rows[7]['status'] == 'parked' and rows[7]['issue'] == 'empty_ip'
    assert rows[8]['role'] == 'c2_dns_decoy' and rows[8]['port_kind'] == 'absent'
    assert [r['label'] for r in rows[9:]] == ['L001', 'L001'] and rows[9]['role'] == 'relay'
    assert all(r['match_state'] == 'not_compared' for r in rows)
    assert doc['summary']['revision_states']['unmatched_input'] == 2


@pytest.mark.parametrize('header', HEADERS)
def test_all_reviewed_headers_bom_crlf_multiline(tmp_path, header):
    fields = header.split(',')
    name = {'domain': 'domains.csv', 'ip': 'ips.csv', 'server_num': 'relays.csv'}[fields[0]]
    values = dict(domain='unit.test', ip='2001:db8::1', port='65535, 1', label='001', role='delivery',
                  type='stun', c2_method='dns_txt', registered='2024-02', observed='2024-02-29',
                  notes='private-note\r\n"quoted"', description='private-description', status='active')
    text = io.StringIO(newline='')
    writer = csv.writer(text)
    writer.writerow(fields)
    writer.writerows([[values.get(k, '') for k in fields]] * 2)
    path = put(tmp_path, text.getvalue().encode('utf-8-sig'), name)
    doc = report(tmp_path)
    assert doc['files'][0]['current_sha256'] == hashlib.sha256(path.read_bytes()).hexdigest()
    item, other = doc['rows']
    assert item['row'] == 2 and other['row'] == (4 if 'notes' in fields else 3)
    if 'type' in fields:
        assert item['role'] == 'stun' and item['method'] is None
    if 'registered' in fields:
        assert item['date_kind'] == 'registered' and item['date'] == '2024-02'
    if 'observed' in fields:
        assert item['date_kind'] == 'observed' and item['date'] == '2024-02-29'


def test_unknowns_are_flagged_not_echoed(tmp_path):
    put(tmp_path, DOMAIN + '\nunit.test,private-method,,private-state,private-note\n')
    put(tmp_path, IP + '\n192.0.2.4,80,private-role,,active,private-note\n', 'ips.csv')
    a, b = report(tmp_path)['rows']
    assert a['method'] == a['status'] == b['role'] == 'unknown'
    assert a['issue'] == b['issue'] == 'unknown_code'


def rejected(result, code):
    assert result.returncode == 2 and not result.stdout
    assert result.stderr.split()[0] == code.encode(), result.stderr[:150]
    assert b'private-' not in result.stderr and b'Traceback' not in result.stderr


@pytest.mark.parametrize('content,code', [
    ('ip,role,role\n', 'header'), ('ip,private-column\n', 'header'), (','.join(['ip'] * 17), 'header'),
    (IP + '\n192.0.2.1,80,c2,,active', 'row'), (IP + '\n"private-open', 'row'),
    (IP + '\n192.0.2.1,80,c2,2025-02-29,active,', 'date'), (b'\xff', 'encoding'),
    (IP + '\nprivate-url,80,c2,,active,', 'ip'),
    (IP + '\n192.0.2.1,80,c2,,active,"' + 'a\n' * 4100 + '"', 'record_limit'),
    (IP + '\n' + '192.0.2.1,80,c2,,active,\n' * 5001, 'row_limit'),
    (b'x' * (2 * 1024 * 1024 + 1), 'byte_limit'),
    *[(IP + f'\n192.0.2.1,"{port}",delivery,,active,private-note', 'port')
      for port in ('0', '65536', '80,,81', '-1', '1,' * 16 + '2')],
])
def test_atomic_errors(tmp_path, content, code):
    put(tmp_path, DOMAIN + '\ngood.test,dns,,active,private-note\n')
    put(tmp_path, content, 'ips.csv')
    result = run(tmp_path)
    rejected(result, code)
    assert result.stderr.split()[1] == b'sample/iocs/ips.csv' and result.stderr.split()[2].isdigit()


def test_only_regular_whitelisted_files_and_paired_options(tmp_path):
    path = put(tmp_path, DOMAIN)
    os.mkfifo(path.with_name('ignored.csv'))
    put(tmp_path / 'nested', 'private-note')
    assert report(tmp_path)['rows'] == []
    rejected(run(tmp_path, '--previous-root', tmp_path), 'arguments')
    rejected(run(tmp_path, '--previous-revision', 'private-arg'), 'arguments')
    rejected(run(tmp_path, '--bad', 'private-arg'), 'arguments')
    path.unlink()
    os.mkfifo(path)
    rejected(run(tmp_path), 'unsafe_path')
    path.unlink()
    path.symlink_to(FIXTURE / 'sample/iocs/domains.csv')
    rejected(run(tmp_path), 'unsafe_path')
    (tmp_path / 'other').symlink_to(FIXTURE / 'sample')
    path.unlink()
    rejected(run(tmp_path), 'unsafe_path')
    rejected(run(tmp_path / 'other/iocs'), 'unsafe_path')


def test_file_limit(tmp_path):
    for i in range(64):
        put(tmp_path, DOMAIN, family=f'sample{i}')
    assert len(report(tmp_path)['files']) == 64
    put(tmp_path, DOMAIN, family='extra')
    rejected(run(tmp_path), 'file_limit')


def test_limit_counts_newline_and_refuses_before_output(tmp_path, monkeypatch):
    from tracedns import research_iocs as cli

    put(tmp_path, DOMAIN + '\nunit.test,dns,,active,\n')
    args = ['--root', str(tmp_path), '--revision', 'new']
    data = cli.produce(args)
    monkeypatch.setattr(cli, 'MAX_JSON', len(data))
    assert cli.produce(args) == data
    monkeypatch.setattr(cli, 'MAX_JSON', len(data) - 1)
    with pytest.raises(cli.Invalid, match='output_limit'):
        cli.produce(args)
    new, old = tmp_path / 'new', tmp_path / 'old'
    label = 'x' * 60
    for root, marker in ((new, 'a'), (old, 'b')):
        row = f'{marker}{label}.{label}.{label}.{label}.test,dns,,active,\n'
        put(root, DOMAIN + '\n' + row * 5000, family='x' * 128)
    rejected(run(new, '--previous-root', old, '--previous-revision', 'old'), 'output_limit')


def test_dated_source_role_does_not_expose_free_text(tmp_path):
    put(tmp_path, IP + '\n192.0.2.1,80,C2 (hardcoded; unresponsive 2025-01-01),,inactive,\n', 'ips.csv')
    item = report(tmp_path)['rows'][0]
    assert item['role'] == 'c2_hardcoded_unresponsive' and item['date'] is None
