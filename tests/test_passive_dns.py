"""Two supplied resolver views are evidence, never active targets."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
HEADER = b'fqdn,rrtype,view,observed_at,status,address\r\n'
ROW = b'alpha.test,A,office,105,ok,192.0.2.1\n'


def run(tmp_path, data, *views):
    return subprocess.run([sys.executable, '-m', 'tracedns.passive_dns', *(views or ('office', 'lab'))],
                          cwd=tmp_path, env={'PYTHONPATH': str(ROOT)}, input=data, capture_output=True, timeout=15)


def test_exact_names_times_and_complete_sets(tmp_path):
    source = b'\xef\xbb\xbf' + HEADER + ROW * 2 + (
        b'Alpha.test.,A,office,105,ok,192.0.2.2\n'
        b'alpha.test,A,office,91,ok,192.0.2.9\n'
        b'alpha.test,A,lab,104,ok,192.0.2.1\n'
        b'alpha.test,AAAA,office,102,ok,2001:db8::1\n'
        b'alpha.test,AAAA,lab,102,ok,2001:db8:0::1\n'
        b'sub.alpha.test,A,office,100,nodata,\n'
        b'other.test,A,office,111,ok,192.0.2.1\n'
        b'other.test,A,office,112,error,\n'
        b'other.test,A,lab,112,ok,192.0.2.1\n'
        b'zone.test,A,office,111,nxdomain,\n'
        b'zone.test,A,lab,111,nodata,\n')
    result = run(tmp_path, source)
    assert result.returncode == 0, result.stderr
    assert not result.stderr and not list(tmp_path.iterdir())
    report = json.loads(result.stdout)
    assert report['views'] == ['office', 'lab'] and report['input_rows'] == 13
    a, aaaa, error, missing, negative = report['items']
    assert a['fqdn'] == 'alpha.test' and a['rrtype'] == 'A'
    assert a['left'] == dict(status='ok', observed_at=105, addresses=['192.0.2.1', '192.0.2.2'])
    assert a['right']['observed_at'] == 104 and a['comparison'] == 'different' and not a['same_time']
    assert aaaa['comparison'] == 'same' and aaaa['same_time']
    assert error['comparison'] == 'not_compared' and error['left']['status'] == 'error'
    assert missing['fqdn'] == 'sub.alpha.test' and missing['right'] is None
    assert missing['comparison'] == 'not_compared' and missing['same_time'] is None
    assert negative['comparison'] == 'different'
    assert report['counts'] == {'same': 1, 'different': 2, 'not_compared': 2}


@pytest.mark.parametrize('bad', [
    b'', ROW, HEADER, HEADER + ROW * 5001, HEADER + b'x' * (2 * 1024 * 1024),
    HEADER + ROW.rstrip(b'\n') + b'\r',
    HEADER + ROW + b'alpha.test,A,office,105,nxdomain,\n',
    HEADER + ROW + b'alpha.test,A,office,1,error,\nalpha.test,A,office,1,nodata,\n',
    *[HEADER + ROW.replace(old, new) for old, new in (
        (b'192.0.2.1', b'::1'), (b'alpha', b'*'), (b'alpha', b'http://private'),
        (b'office', b'unselected'), (b'105', b'0'), (b'105', b'1.5'), (b'105', b'9' * 70),
        (b'ok', b'nodata'), (b'192.0.2.1', b''), (b'alpha', b'\xff'), (b'A,', b'TXT,'),
    )],
])
def test_bad_input_is_atomic_and_sanitized(tmp_path, bad):
    result = run(tmp_path, bad)
    assert result.returncode == 2 and not result.stdout
    assert result.stderr == b'invalid_passive_dns_input\n'


def test_duplicate_view_and_row_boundary(tmp_path):
    assert run(tmp_path, HEADER + ROW, 'office', 'office').returncode == 2
    report = json.loads(run(tmp_path, HEADER + ROW * 5000).stdout)
    assert report['input_rows'] == 5000 and report['counts']['not_compared'] == 1
