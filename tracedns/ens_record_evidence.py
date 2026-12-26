"""Strict, opt-in interpretation of an ENS record. No provider or alert I/O."""
from ipaddress import IPv4Address, IPv6Address
import re

METHOD = 'ipv6_last4_xor32_le_v1'


def record_key(options):
    if type(options) is not dict or options.keys() != {'key_u32'}:
        raise ValueError('expected only key_u32 in ens_options')
    key = options['key_u32']
    if type(key) is str and re.fullmatch('0x[0-9A-Fa-f]{8}', key):
        return int(key, 16)
    if type(key) is int and 0 <= key <= 0xffffffff:
        return key
    raise ValueError('key_u32 must be an unsigned 32-bit integer or 0x followed by eight hex digits')


def interpret(record, options):
    """Return a complete (state, managed addresses) pair or reject the entire answer."""
    key = record_key(options)
    if (type(record) is not str or len(record) > 4096 or record.count(',') >= 64
            or not re.fullmatch('[0-9A-Fa-f:, ]+', record)):
        raise ValueError('invalid_ens_record')
    answers = set()
    for token in record.split(','):
        try:
            address = IPv6Address(token.strip(' '))
        except ValueError:
            raise ValueError('invalid_ens_record') from None
        # The input is network order; the resulting uint32 is displayed low byte first.
        word = int.from_bytes(address.packed[-4:], 'big') ^ key
        answers.add(IPv4Address(word.to_bytes(4, 'little')))
    if answers == {IPv4Address('127.0.0.1')}:
        return 'parked', []
    if any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in answers):
        raise ValueError('invalid_ens_record')
    return 'candidate', sorted(map(str, answers))
