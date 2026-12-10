"""Run the actual definition-only browser VT owner with Node."""
from pathlib import Path
import json
import os
import subprocess

from http_api.domain_precheck import _calc_anomaly

ROOT = Path(__file__).resolve().parents[1]


def test_domain_verify_vt_owner(tmp_path):
    # Real Python producer parity, including duplicate cohorts and binary-float
    # half-way rounding. These values are computed, not handwritten expectations.
    cases = []
    for n in range(1, 201):
        ips = [f'8.8.0.{i + 1}' for i in range(n)]
        if n > 8:
            ips[-1] = ips[0]
        reports = {ip: {'malicious': int(i % 3 == 0), 'suspicious': int(i % 7 == 0),
                        'asn': 100 + i % 4, 'country': ['US', 'KR', 'DE'][i % 3]}
                   for i, ip in enumerate(ips)}
        score, signals = _calc_anomaly([reports[ip] for ip in ips], n)
        cases.append({'ips': ips, 'reports': reports, 'score': score, 'signals': signals})
    for n in (16, 80):
        for malicious in range(1, n):
            ips = [f'8.8.0.{i + 1}' for i in range(n)]
            reports = {ip: {'malicious': int(i < malicious), 'suspicious': 0}
                       for i, ip in enumerate(ips)}
            score, signals = _calc_anomaly(list(reports.values()), n)
            cases.append({'ips': ips, 'reports': reports, 'score': score, 'signals': signals})
    fixture = tmp_path / 'python-vt-parity.json'
    fixture.write_text(json.dumps(cases))
    result = subprocess.run(['node', '--test', 'tests/test_domain_verify_vt.js'],
                            cwd=ROOT, capture_output=True, text=True, timeout=30,
                            env={**os.environ, 'TRACEDNS_VT_PARITY': str(fixture)})
    assert result.returncode == 0, result.stdout + result.stderr
