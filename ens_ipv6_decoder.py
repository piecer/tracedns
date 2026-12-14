#!/usr/bin/env python3
"""Fetch an ENS text record and decode embedded IPv4 indicators."""

import argparse
import json
import sys

from ens_decoder import WATCH_METHOD, decode_ens_hidden_ips, ens_watch_target, parse_ens_options
from ens_query import EnsQueryError, fetch_ens_text_record, format_ens_error
from monitor.diagnostics import diagnostic_reason


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fetch an ENS text record and decode IPv4 indicators."
    )
    parser.add_argument(
        "ens_name",
        nargs="?",
        default="",
        help="ENS name to query (required unless --ens-node is supplied)",
    )
    parser.add_argument("--rpc", required=True, help="Ethereum mainnet RPC URL")
    parser.add_argument(
        "--key",
        default="ipv6",
        help="ENS text record key to read (default: ipv6)",
    )
    parser.add_argument(
        "--raw-only",
        action="store_true",
        help="Only print the raw ENS text record",
    )
    parser.add_argument(
        "--decode-method",
        default="ipv6_5to8_xor",
        help="ENS decode method (default: ipv6_5to8_xor)",
    )
    parser.add_argument(
        "--xor-byte",
        default=None,
        help="XOR byte for xor-based methods (default: 0xA5)",
    )
    parser.add_argument(
        "--ens-node",
        default="",
        help="Raw ENS bytes32 nodehash to query instead of namehash(ens_name)",
    )
    parser.add_argument(
        "--ens-resolver",
        default="",
        help="Resolver contract address to query directly (skips registry resolver lookup)",
    )
    parser.add_argument(
        "--ens-options",
        default="",
        help='JSON object for ENS decoder options (ex: {"xor_byte":"0xA5"})',
    )

    args = parser.parse_args()
    if not args.ens_name.strip() and not args.ens_node.strip():
        parser.error("an explicit ens_name or --ens-node is required")

    try:
        watch = args.decode_method.strip() == WATCH_METHOD
        if watch:
            if args.xor_byte is not None or args.ens_options:
                raise ValueError('This watch does not accept decoder overrides')
            target = ens_watch_target(args.ens_name, args.key, node=args.ens_node, resolver=args.ens_resolver)
            print(f"[+] Report role   : {target['role']} candidate (unverified)")
            ens_options = {}
        elif args.ens_options:
            try:
                ens_options = parse_ens_options(args.ens_options, legacy_xor_byte=args.xor_byte, strict=True)
            except Exception as exc:
                raise ValueError(f"invalid --ens-options: {exc}") from exc
        else:
            ens_options = parse_ens_options(None, legacy_xor_byte='0xA5' if args.xor_byte is None else args.xor_byte)

        try:
            raw_value = fetch_ens_text_record(
                args.rpc,
                args.ens_name,
                args.key,
                ens_node=args.ens_node or None,
                resolver_address=args.ens_resolver or None,
                **({'watch_profile': True} if watch else {}),
            )
        except Exception as exc:
            if not watch:
                raise
            print(f"[!] ENS query error: {diagnostic_reason(exc)}", file=sys.stderr)
            return 1
        ips = [] if args.raw_only else decode_ens_hidden_ips(
            raw_value, method=args.decode_method, ens_options=ens_options,
            **({'domain': args.ens_name, 'text_key': args.key} if watch else {}))
        if watch and not args.raw_only and not ips:
            raise ValueError('No valid public IPv4 candidate in this record')
        print(f"[+] ENS name      : {args.ens_name}")
        if args.ens_node:
            print(f"[+] ENS node      : {args.ens_node}")
        if args.ens_resolver:
            print(f"[+] Resolver      : {args.ens_resolver}")
        print(f"[+] Text key      : {args.key}")
        print(f"[+] Raw text value: {raw_value}")
        if ens_options:
            print(f"[+] Decode options: {json.dumps(ens_options, ensure_ascii=False, sort_keys=True)}")

        if args.raw_only:
            return 0

        print("[+] Decoded IPv4s :")
        for ip in ips:
            print(ip)

        return 0

    except EnsQueryError as exc:
        print(f"[!] ENS query error: {format_ens_error(exc)}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
