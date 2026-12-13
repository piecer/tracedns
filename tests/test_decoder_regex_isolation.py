"""Admission and contained execution of untrusted A/TXT DSL patterns."""
import json
import subprocess
import sys
import threading

import pytest

import a_decoder
import decoder_registry
import regex_safety
import txt_decoder
from decoder_validation import validate_legacy_steps, validate_steps
from http_api.decoder_crud import handle_decoders_custom_preview
import test_local_ai_decoder_preview as preview


FACTORIES = {'TXT': txt_decoder.create_custom_decoder, 'A': a_decoder.create_custom_a_decoder}
preview_context = preview.preview_context


@pytest.mark.parametrize('kind', FACTORIES)
@pytest.mark.parametrize('pattern', [r'(a|a)*$', r'(\w+\s?)+$', r'x|(?=(?:(a|a))+$)', r'(?:\w+\s?)+$'])
def test_unsafe_admission_before_preview_or_factory(kind, pattern, preview_context):
    steps = [{'op': 'regex', 'pattern': pattern, 'group': 0}]
    assert regex_safety.validate_pattern(pattern)
    with pytest.raises(regex_safety.ReDoSValidationError):
        FACTORIES[kind](steps)
    for validate in (validate_steps, validate_legacy_steps):
        assert validate(steps, kind) == (False, 'invalid or unsafe regex')
    response = preview.PreviewResponse({'decoder_type': kind, 'steps': steps, 'sample': ''})
    handle_decoders_custom_preview(preview_context, response)
    assert response.status == 400
    assert json.loads(response.wfile.getvalue())['decoded'] == []


def test_unflagged_backtracking_is_killed_not_reported_as_no_match():
    # This pattern is intentionally accepted for saved catalog compatibility.
    # An independent outer guard prevents a regression from wedging pytest.
    code = """
import a_decoder
import regex_safety
import txt_decoder
p = regex_safety.compile_safe_regex('(a|aa)+$')
try:
    p.search('a' * 200 + '!')
except regex_safety.RegexExecutionError:
    assert p.match('aa').group() == 'aa'
else:
    raise AssertionError('timeout returned a normal result')
for factory in (txt_decoder.create_custom_decoder, a_decoder.create_custom_a_decoder):
    decoder = factory([{'op': 'regex', 'pattern': '(192[.]0[.]2[.]1|a*a*a*a*a*b)$'}])
    try:
        decoder(['192.0.2.1', 'a' * 400 + '!'])
    except regex_safety.RegexExecutionError:
        assert decoder(['192.0.2.1']) == ['192.0.2.1']
    else:
        raise AssertionError('decoder published partial results after a timeout')
"""
    try:
        subprocess.run([sys.executable, '-c', code], timeout=4, check=True)
    except subprocess.TimeoutExpired:
        pytest.fail('regex blocked the caller past the external guard')


@pytest.fixture
def children(monkeypatch):
    launch = subprocess.Popen
    observed = []

    def track(*args, **kwargs):
        child = launch(*args, **kwargs)
        observed.append(child)
        return child

    monkeypatch.setattr(subprocess, 'Popen', track)
    yield observed
    assert all(child.poll() is not None for child in observed)


@pytest.mark.parametrize('kind', FACTORIES)
def test_preview_and_registered_decoder_isolate_whole_batch(kind, preview_context, children):
    steps = [{'op': 'regex', 'pattern': r'addr=(?P<ip>[0-9.]+)', 'group': 'ip'},
             {'op': 'regex', 'pattern': r'\d{1,3}(?:\.\d{1,3}){3}', 'group': 0}]
    response = preview.PreviewResponse({'decoder_type': kind, 'steps': steps, 'sample': 'addr=192.0.2.1'})
    handle_decoders_custom_preview(preview_context, response)
    assert response.status == 200
    assert json.loads(response.wfile.getvalue())['decoded'] == ['192.0.2.1']
    assert len(children) == 1 and children[0].poll() is not None

    register = txt_decoder.register_custom_decoder if kind == 'TXT' else a_decoder.register_custom_a_decoder
    decode = txt_decoder.decode_txt_hidden_ips if kind == 'TXT' else a_decoder.decode_a_hidden_ips
    before = decoder_registry.snapshot_registry()
    name = 'isolated_test_decoder'
    try:
        assert register(name, steps)
        assert decode(['addr=192.0.2.1', 'none', 'addr=192.0.2.2'], method=name) == ['192.0.2.1', '192.0.2.2']
        assert len(children) == 2 and children[1].poll() is not None
        # The programmatic factory retains the caller's live list. A new
        # expression cannot borrow an old one's validation or compiled result.
        steps[0] = {'op': 'regex', 'pattern': r'(a|a)*(?P<ip>.*)$', 'group': 'ip'}
        assert decode(['192.0.2.1'], method=name) == []
        assert len(children) == 2
    finally:
        decoder_registry.publish(before)


@pytest.mark.parametrize('kind', FACTORIES)
def test_spawn_failure_is_not_a_match_or_a_partial_preview(kind, preview_context, monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError('private launch failure')

    monkeypatch.setattr(subprocess, 'Popen', unavailable)
    steps = [{'op': 'regex', 'pattern': '(.*)'}]
    decoder = FACTORIES[kind](steps)
    assert decoder is not None
    with pytest.raises(regex_safety.RegexExecutionError):
        decoder(['192.0.2.1'])
    response = preview.PreviewResponse({'decoder_type': kind, 'steps': steps, 'sample': '192.0.2.1'})
    handle_decoders_custom_preview(preview_context, response)
    assert response.status == 500
    assert json.loads(response.wfile.getvalue())['decoded'] == []
    assert b'private' not in response.wfile.getvalue()


@pytest.mark.parametrize('kind', ['direct', *FACTORIES])
def test_input_bound_before_worker_without_truncating_to_a_match(kind, children):
    ip = '192.0.2.1'
    text = 'é' * (regex_safety.MAX_INPUT_LENGTH - len(ip)) + ip
    pattern = r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$'
    if kind == 'direct':
        compiled = regex_safety.compile_safe_regex(pattern)
        match = compiled.search(text)
        assert match is not None and match.group('ip') == ip
        with pytest.raises(regex_safety.RegexExecutionError):
            compiled.search(text + '!')
    else:
        decoder = FACTORIES[kind]([{'op': 'regex', 'pattern': pattern, 'group': 'ip'}])
        assert decoder is not None
        assert decoder([text]) == [ip]
        with pytest.raises(regex_safety.RegexExecutionError):
            decoder([text + '!'])
    assert len(children) == 1


def test_optional_prefix_and_delimited_repeats_keep_python_capture_semantics():
    pattern = r'(?P<tag>[a-z]+\s?)?(?P<ip>\d+(?:\.\d+){3})'
    compiled = regex_safety.compile_safe_regex(pattern)
    match = compiled.fullmatch('192.0.2.1')
    assert match is not None and match.group('tag') is None
    assert match.span('tag') == (-1, -1)
    assert match.group(0) == match.group(2) == match.group('ip') == '192.0.2.1'
    assert compiled.findall('tag 192.0.2.1,192.0.2.2') == [('tag ', '192.0.2.1'), ('', '192.0.2.2')]


def test_unreaped_worker_keeps_capacity_until_retired(monkeypatch):
    launch = subprocess.Popen
    children = []

    def stalled(*args, **kwargs):
        child = launch([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(5)'], **kwargs)
        children.append(child)
        monkeypatch.setattr(child, 'kill', lambda: None)
        return child

    monkeypatch.setattr(regex_safety, '_SLOTS', threading.BoundedSemaphore(1))
    compiled = regex_safety.compile_safe_regex('(ip)')
    try:
        with monkeypatch.context() as scope:
            scope.setattr(regex_safety, '_TIMEOUT', 0.05)
            scope.setattr(subprocess, 'Popen', stalled)
            with pytest.raises(regex_safety.RegexExecutionError):
                compiled.search('ip')
            assert len(children) == 1 and children[0].poll() is None
            with pytest.raises(regex_safety.RegexExecutionError):
                compiled.search('ip')
            assert len(children) == 1
    finally:
        for child in children:
            launch.kill(child)
            child.wait(timeout=1)
    assert compiled.search('ip') is not None
