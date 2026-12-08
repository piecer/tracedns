"""TXT-only DSL parity: preview and registration retain legacy semantics."""
import base64
from typing import Any
from unittest.mock import patch

import pytest

import regex_safety
import txt_decoder as td


@pytest.fixture
def name():
    value = 'test_txt_factory'
    assert value not in td.TXT_DECODE_METHODS
    before = dict(td.TXT_DECODE_METHODS)
    yield value
    td.unregister_custom_decoder(value)
    assert dict(td.TXT_DECODE_METHODS) == before


def build_pair(steps, name):
    before = dict(td.TXT_DECODE_METHODS)
    preview = td.create_custom_decoder(steps)
    assert preview is not None
    assert dict(td.TXT_DECODE_METHODS) == before
    assert td.register_custom_decoder(name, steps) is True
    return preview, td.TXT_DECODE_METHODS[name]


def encoded(value):
    return base64.b64encode(value).decode('ascii').rstrip('=')


@pytest.mark.parametrize(('steps', 'values', 'expected'), [
    ([{'op': 'ascii'}], ['"192.000.2.1"', '8.8.8.8|1.1.1.1,8.8.8.8', None],
     ['1.1.1.1', '192.000.2.1', '8.8.8.8']),
    ([{'op': 'ascii'}], ['1.1.1.1;8.8.8.8|9.9.9.9'], ['1.1.1.1']),
    ([{'op': 'regex', 'pattern': r'ip:([0-9.]+)'}],
     ['ip:192.0.2.1', 'ip:999.0.0.1', 'no-match'], ['192.0.2.1']),
    ([{'op': 'regex', 'pattern': r'ip:(?P<ip>[0-9.]+)', 'group': 'ip'}],
     ['ip:192.0.2.1'], ['192.0.2.1']),
    ([{'op': 'regex', 'pattern': r'([0-9.]+)', 'group': 9}], ['192.0.2.1'], []),
    ([{'op': 'regex', 'pattern': None}], ['192.0.2.1'], []),
    ([{'op': 'regex', 'pattern': ''}], ['192.0.2.1'], []),
    ([{'op': 'base64'}], [encoded(b'\xc0\x00\x02\x01'), '!', 'a'], ['192.0.2.1']),
    ([{'op': 'urlsafe_b64'}], ['____AA', 'a'], ['255.255.255.0']),
    ([{'op': 'base64'}, {'op': 'ascii'}], [encoded(b'\xff192.0.2.1')], ['192.0.2.1']),
    ([{'op': 'base64'}, {'op': 'extract_ip_prefix'}],
     [encoded(b'192.0.2.1:443')], ['192.0.2.1']),
    ([{'op': 'extract_ip_prefix'}], ['192.0.2.1:443', 'bad'], ['192.0.2.1']),
    # A bytes-producing step does not implicitly become the next regex's string.
    ([{'op': 'base64'}, {'op': 'regex', 'pattern': r'([0-9.]+)'}],
     [encoded(b'192.0.2.1')], []),
    ([{'op': 'base64'}, {'op': 'base64'}], [encoded(b'AQIDBA==')], []),
    ([{'op': 'xor_hex', 'key': '00'}, {'op': 'ascii'}], ['192.0.2.1'], ['192.0.2.1']),
    ([{'op': 'base64'}, {'op': 'xor_hex', 'key': '01020304'}],
     [encoded(b'\x00\x00\x00\x00')], ['1.2.3.4']),
    ([{'op': 'xor_hex', 'key': 'not-hex'}], ['192.0.2.1'], []),
    ([{'op': 'xor_hex', 'key': 10}], ['192.0.2.1'], []),
    ([{'op': 'xor_hex', 'key': ''}], ['192.0.2.1'], []),
    ([{'op': 'ascii'}], None, []),
])
def test_create_and_register_dsl_golden_parity(name, steps, values, expected):
    for decoder in build_pair(steps, name):
        assert decoder(values, domain='example.test', unused=True) == expected


@pytest.mark.parametrize('steps', [None, (), [], {}, 'ascii', [None], [{}],
                                  [{'op': 'unknown'}], [{'op': 'regex'}], [{'op': 'xor_hex'}]])
def test_invalid_steps_do_not_mutate_registry(name, steps):
    before = dict(td.TXT_DECODE_METHODS)
    assert td.create_custom_decoder(steps) is None
    assert td.register_custom_decoder(name, steps) is False
    assert dict(td.TXT_DECODE_METHODS) == before


@pytest.mark.parametrize('bad_name', [None, 1, '', ' ', 'bad name', 'bad/name', 'plain_ip'])
def test_invalid_or_existing_name_precedes_steps_validation(bad_name):
    before = dict(td.TXT_DECODE_METHODS)
    # Unhashable op would raise if validation incorrectly ran before the name check.
    assert td.register_custom_decoder(bad_name, [{'op': []}]) is False
    assert dict(td.TXT_DECODE_METHODS) == before


def test_validation_preserves_type_error_for_unhashable_op(name):
    before = dict(td.TXT_DECODE_METHODS)
    with pytest.raises(TypeError):
        td.create_custom_decoder([{'op': []}])
    with pytest.raises(TypeError):
        td.register_custom_decoder(name, [{'op': []}])
    assert dict(td.TXT_DECODE_METHODS) == before


@pytest.mark.parametrize('pattern', [r'(a+)+', '['])
def test_regex_validation_labels_exceptions_and_registry_atomicity(name, pattern):
    before = dict(td.TXT_DECODE_METHODS)
    steps = [{'op': 'ascii'}, {'op': 'regex', 'pattern': pattern}]
    with patch.object(regex_safety, 'compile_safe_regex', wraps=regex_safety.compile_safe_regex) as compile_regex:
        with pytest.raises(regex_safety.ReDoSValidationError) as preview_error:
            td.create_custom_decoder(steps)
        assert compile_regex.call_args.kwargs == {'name': 'TXT-decoder:unregistered:1'}
        with pytest.raises(regex_safety.ReDoSValidationError) as registered_error:
            td.register_custom_decoder(name, steps)
        assert compile_regex.call_args.kwargs == {'name': f'TXT-decoder:{name}:1'}
    assert type(preview_error.value) is type(registered_error.value)
    assert str(preview_error.value) == str(registered_error.value)
    assert dict(td.TXT_DECODE_METHODS) == before


def test_decoders_keep_original_steps_reference_and_exceptions(name):
    steps: list[Any] = [{'op': 'ascii'}]
    decoders = build_pair(steps, name)
    steps.append({'op': 'regex', 'pattern': r'(192\.0\.2\.1)'})
    for decoder in decoders:
        assert decoder(['192.0.2.1', '8.8.8.8']) == ['192.0.2.1']
    steps[1]['pattern'] = r'(8\.8\.8\.8)'
    for decoder in decoders:
        assert decoder(['192.0.2.1', '8.8.8.8']) == ['8.8.8.8']
        with pytest.raises(AttributeError):
            decoder([['192.0.2.1']])
    steps[:] = [None]
    for decoder in decoders:
        with pytest.raises(AttributeError):
            decoder(['192.0.2.1'])
    steps[:] = [{'op': 'unknown'}]
    for decoder in decoders:
        assert decoder(['192.0.2.1']) == []


def test_preview_and_registration_use_one_decoder_implementation(name):
    preview, registered = build_pair([{'op': 'ascii'}], name)
    assert preview is not registered
    assert preview.__code__ is registered.__code__
