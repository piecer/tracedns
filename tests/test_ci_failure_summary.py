"""Exercise the standalone summary with the same artifact shapes as CI."""
import json
import os
from pathlib import Path
import subprocess
import sys


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/ci/failure_summary.py'


def summary(root):
    result = subprocess.run([sys.executable, SCRIPT, root], capture_output=True, text=True, timeout=10,
                            env={'PRIVATE_ENV': 'PRIVATE', 'PYTHONDONTWRITEBYTECODE': '1'})
    assert result.returncode == 0, result.stderr
    assert result.stderr == ''
    assert 'PRIVATE' not in result.stdout and '::' not in result.stdout
    assert len(result.stdout.encode()) <= 4096
    return result.stdout


def test_junit_uses_testcase_outcomes_not_headers_messages_or_control_names(tmp_path):
    (tmp_path / 'PRIVATE.xml').write_text('''<?xml version="1.0" encoding="utf-8"?>
    <testsuites><testsuite failures="92">
      <testcase classname="tests.test_ai_settings_catalog_readiness"
                name="test_decoder_waits_for_catalog_application[startup]">
        <failure message="PRIVATE">::error::PRIVATE</failure><failure/>
      </testcase>
      <testcase classname="tests.test_ai_settings_catalog_readiness"
                name="test_decoder_success_path_reports_the_real_failed_envelope"/>
      <testcase classname="tests.test_ai_settings_body_retirement"
                name="test_ai_settings_body_observer_drains_before_retirement[body-failure]"/>
      <testcase classname="tests.test_ai_settings_application_browser"
                name="test_actual_ai_settings_privacy_refusal_browser[final-key]"/>
      <testcase classname="tests.test_ai_settings_application_browser"
                name="test_actual_ai_settings_privacy_refusal_browser[initial]"><error/></testcase>
      <testcase classname="PRIVATE" name="test_decoder_waits_for_catalog_application[startup]"><skipped/></testcase>
    </testsuite></testsuites>''')
    (tmp_path / 'second.xml').write_text('<testsuite><testcase name="PRIVATE"><system-out>'
                                        '&lt;failure/&gt;</system-out></testcase></testsuite>')
    text = summary(tmp_path)
    assert f'Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}' in text
    assert 'JUnit: reports=2, cases=7, failed=1, errors=1, skipped=1' in text
    assert 'Failed or errored cases: catalog startup=1, privacy refusal control=1' in text
    assert 'Passed negative controls: inner assertion=2, privacy refusal=1' in text


def test_unsafe_or_partial_junit_never_contributes_even_a_well_formed_prefix(tmp_path):
    case = '<testcase><failure/></testcase>'
    dtd = '<!DOCTYPE testsuite [<!ENTITY x "PRIVATE">]><testsuite>' + case + '&x;</testsuite>'
    invalid = [dtd.encode(), dtd.encode('utf-16'),
               b'<!DOCTYPE testsuite SYSTEM "file:///PRIVATE"><testsuite/>',
               ('<testsuite>' + case).encode(), b'<other/>',
               ('<testsuites>' * 100 + '</testsuites>' * 100).encode()]
    for index, data in enumerate(invalid):
        (tmp_path / f'PRIVATE{index}.xml').write_bytes(data)
    (tmp_path / 'valid.xml').write_text('<testsuite><testcase/></testsuite>')
    text = summary(tmp_path)
    assert 'JUnit: reports=1, cases=1, failed=0, errors=0' in text
    assert 'Partial scan' in text


def test_scan_refuses_symlink_components_special_files_and_oversized_reports(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    other = outside / 'case.xml'
    other.write_text('<testsuite><testcase><failure/></testcase></testsuite>')
    root = tmp_path / 'artifacts'
    nested = root / 'app'
    nested.mkdir(parents=True)
    (nested / 'real.xml').write_text('<testsuite><testcase/></testsuite>')
    (root / 'link.xml').symlink_to(other)
    (root / 'link').symlink_to(outside)
    os.mkfifo(root / 'pipe.xml')
    with (root / 'large.xml').open('wb') as handle:
        handle.write(other.read_bytes())
        handle.truncate(8 * 1024 * 1024)
    text = summary(root)
    assert 'JUnit: reports=1, cases=1, failed=0' in text
    assert 'Partial scan' in text
    alias = tmp_path / 'alias'
    alias.symlink_to(root)
    for path in (alias, alias / 'app', tmp_path / 'missing', other):
        text = summary(path)
        assert 'JUnit: unavailable' in text and 'Settings: unavailable' in text
        assert 'failed=0' not in text


def test_directory_depth_and_entry_caps_include_irrelevant_files(tmp_path):
    folder = tmp_path.joinpath(*(['deep'] * 16))
    folder.mkdir(parents=True)
    (folder / 'deep.xml').write_text('<testsuite><testcase/></testsuite>')
    assert 'JUnit: unavailable' in summary(tmp_path)
    shallow = tmp_path / 'shallow'
    shallow.mkdir()
    for n in range(4097):
        (shallow / f'{n}.log').touch()
    assert 'Partial scan' in summary(shallow)


def pool(*rows):
    return {'count': len(rows), 'records': list(rows), 'capture_failed': False, 'truncated': False, 'contended': False}


def settings(outcome: object = 'assertion_failed', committed: object = False, phase: object = 'load'):
    return {
        'outcome': outcome, 'capture_failed': False, 'sources_unchanged': True,
        'settings_http': pool({'status': 200, 'code': None, 'committed': True},
                              {'status': 503, 'code': 'privacy_unavailable', 'committed': committed}),
        'settings_encode': pool({'phase': 'commit', 'outcome': 'returned'}, {'phase': phase, 'outcome': 'raised'}),
        'privacy_diagnostics': pool({'event': 'slice_full', 'terminal_status': 'deadline', 'code': None,
                                     'phase': 'final_fence', 'remaining_s': 0.99393697, 'slice_remaining_s': -0.00117182,
                                     'function': 'PRIVATE'},
                                    {'event': 'check_failed', 'phase': 'check', 'remaining_s': 0.99383,
                                     'slice_remaining_s': None, 'capture_missing': True}),
        'job_http': {'failure': pool({'httpStatus': 503, 'errorCode': 'privacy_unavailable'})},
        'message': 'PRIVATE\n::error::PRIVATE', 'revision': 987654321,
    }


def store(root, label, document):
    folder = root / 'unit-local-ai-app' / f'settings-PRIVATE-{label}'
    folder.mkdir(parents=True)
    (folder / 'server.json').write_text(json.dumps(document))
    return folder


def test_settings_separates_returned_refusal_from_load_and_retains_both_signed_budgets(tmp_path):
    store(tmp_path, 'load', settings())
    control = settings('returned', True, 'response')
    control['privacy_diagnostics']['records'][0].update(event='reject', code='deadline', phase='capture',
                                                         remaining_s=0.994, slice_remaining_s=-0.003)
    store(tmp_path, 'control', control)
    inner = settings()
    inner.update(settings_http=pool(), settings_encode=pool(), privacy_diagnostics=pool())
    store(tmp_path, 'inner', inner)
    (tmp_path / 'server.json').write_text(json.dumps(settings()))  # unrelated browser fixture
    text = summary(tmp_path)
    assert 'JUnit: unavailable' in text and '987654321' not in text
    assert 'Settings: invocations=3, returned=1, assertion_failed=2' in text
    assert 'not JUnit failures' in text
    assert 'HTTP 503=2, privacy_unavailable=2' in text
    assert 'Raised encodes: load=1, commit=0, response=1' in text
    load, returned = [row for row in text.splitlines() if 'remaining_ms=' in row]
    assert 'outcome=assertion_failed' in load and 'committed=false' in load and 'raised=load' in load
    assert 'phase=final_fence' in load and 'event=slice_full' in load and 'terminal_status=deadline' in load
    assert 'remaining_ms=993.937, slice_remaining_ms=-1.172' in load
    assert 'outcome=returned' in returned and 'committed=true' in returned and 'raised=response' in returned
    assert 'phase=capture' in returned and 'event=reject' in returned and 'code=deadline' in returned
    assert 'remaining_ms=994.000, slice_remaining_ms=-3.000' in returned
    assert 'Partial' not in text


def test_settings_rejects_untrusted_labels_non_numeric_budgets_and_ambiguous_json(tmp_path):
    doc = settings(['PRIVATE'], 1, {'PRIVATE': 'load'})
    doc['settings_http'] = pool({'status': '503', 'code': 'privacy_unavailable', 'committed': True},
                                {'status': 503.0, 'code': 'privacy_unavailable', 'committed': True},
                                {'status': 503, 'code': 'PRIVATE', 'committed': True},
                                {'status': 503, 'code': 'privacy_unavailable', 'committed': 1})
    doc['privacy_diagnostics'] = pool({'event': ['reject'], 'phase': 'PRIVATE', 'code': {'PRIVATE': 1},
                                       'terminal_status': 'deadline\n::PRIVATE', 'remaining_s': True,
                                       'slice_remaining_s': -86401}, 3)
    store(tmp_path, 'unsafe', doc)
    invalid = [b'{"outcome":"PRIVATE","outcome":"returned"}', b'[]', b'{"PRIVATE":NaN}',
               b'{}', b'\xff', b'[' * 1500 + b']' * 1500, b'{"outcome":"returned"}' + b' ' * 300000]
    for n, raw in enumerate(invalid):
        (store(tmp_path, n, {}) / 'server.json').write_bytes(raw)
    text = summary(tmp_path)
    assert 'Settings: invocations=1, returned=0' in text
    assert 'HTTP 503=2, privacy_unavailable=1' in text
    assert 'outcome=unknown' in text and 'committed=unknown' in text and 'raised=unknown' in text
    assert 'event=unknown, phase=unknown, code=unknown, terminal_status=unknown' in text
    assert 'remaining_ms=unknown, slice_remaining_ms=unknown' in text
    assert 'Partial scan' in text and 'Partial settings diagnostics' in text


def test_settings_missing_streams_preserve_observed_http_not_invented_budgets(tmp_path):
    store(tmp_path, 'partial', {'settings_http': pool({'status': 503, 'code': 'privacy_unavailable',
                                                        'committed': False})})
    text = summary(tmp_path)
    assert 'HTTP 503=1, privacy_unavailable=1' in text
    assert 'Raised encodes: unavailable' in text and 'Privacy diagnostics: unavailable' in text
    assert 'Partial settings diagnostics' in text and 'remaining_ms=' not in text


def test_job_privacy_failure_on_successful_poll_is_not_a_settings_503(tmp_path):
    doc = settings()
    doc['settings_http'] = pool({'status': 200, 'code': None})
    doc['settings_encode'] = pool({'phase': 'load', 'outcome': 'returned'})
    doc['job_http']['failure'] = pool({'requestKind': 'poll', 'httpStatus': 200, 'status': 'failed',
                                       'errorCode': 'privacy_unavailable', 'capture_missing': False},
                                      {'requestKind': 'poll', 'httpStatus': 200, 'status': 'failed',
                                       'errorCode': 'PRIVATE', 'capture_missing': False})
    doc['privacy_diagnostics'] = pool({'event': 'reject', 'code': 'deadline', 'phase': 'check',
                                        'remaining_s': 119.81, 'slice_remaining_s': None})
    store(tmp_path, 'job', doc)
    (tmp_path / 'jobs.xml').write_text('<testsuite><testcase><failure/></testcase></testsuite>')
    text = summary(tmp_path)
    assert 'JUnit: reports=1, cases=1, failed=1,' in text
    assert 'HTTP 503=0, privacy_unavailable=0' in text
    assert 'failed job polls with privacy_unavailable=1' in text
    assert 'privacy_503=0' in text and 'job_privacy_polls=1' in text
    assert 'code=deadline' in text and 'remaining_ms=119810.000' in text
    assert 'slice_remaining_ms=unknown' in text


def test_capture_flags_and_censored_samples_are_visible(tmp_path):
    doc = settings()
    doc['settings_http']['contended'] = True
    store(tmp_path, 'flag', doc)
    assert 'Partial settings diagnostics' in summary(tmp_path)
    for n in range(12):
        store(tmp_path, n, settings('returned', True, 'response'))
    text = summary(tmp_path)
    assert 'HTTP 503=13, privacy_unavailable=13' in text
    assert 'showing 8 of 13' in text
    assert text.count('slice_remaining_ms=') == 8 and 'outcome=assertion_failed' in text


def test_missing_sibling_settings_report_is_visible_alongside_valid_evidence(tmp_path):
    store(tmp_path, 'valid', settings())
    (tmp_path / 'unit-local-ai-app' / 'settings-PRIVATE-missing').mkdir()
    text = summary(tmp_path)
    assert 'HTTP 503=1, privacy_unavailable=1' in text
    assert 'Partial settings diagnostics' in text


def test_report_limit_does_not_claim_complete_counts(tmp_path):
    for n in range(129):
        (tmp_path / f'{n}.xml').write_text('<testsuite><testcase/></testsuite>')
    text = summary(tmp_path)
    assert 'JUnit: reports=128, cases=128' in text and 'Partial scan' in text
