"""OpenAPI contract generated from the actual versioned mount registry.

Flexible legacy observation/analysis payloads deliberately allow extra fields.
This is documentation, not a second validation or authorization implementation.
"""
import copy
from typing import Any

from decoder_registry import MAX_CUSTOM_DECODERS
from ens_decoder import RECORD_METHOD
from models import RAW_A_LIMIT
from http_api.rest import PATTERNS, PREFIX, ROUTES
from http_api.local_ai_schema import (
    REQUEST_SCHEMA as AI_REQUEST, EMPTY_SCHEMA as AI_EMPTY, STATUS_SCHEMA as AI_STATUS,
    JOB_SCHEMA as AI_JOB, CANCEL_SCHEMA as AI_CANCEL, ERROR_SCHEMA as AI_ERROR,
)
from http_api.ai_settings_schema import (
    REQUEST_SCHEMA as AI_SETTINGS_REQUEST, GET_SCHEMA as AI_SETTINGS_GET,
    POST_SCHEMA as AI_SETTINGS_POST, ERROR_SCHEMA as AI_SETTINGS_ERROR,
)
from http_api.delivery_health import HEALTH_SCHEMA, PROGRESS_SCHEMA
from http_api.delivery_diagnostics import DIAGNOSTICS_SCHEMA
from http_api.teams_test import REQUEST_SCHEMA as TEAMS_TEST_REQUEST, RESULT_SCHEMA as TEAMS_TEST_RESULT
from http_api.delivery_resend import (
    PATHS as RESEND_PATHS, PREVIEW_REQUEST_SCHEMA, PREVIEW_RESULT_SCHEMA,
    CONFIRM_REQUEST_SCHEMA, CONFIRM_RESULT_SCHEMA,
)

STRING = {'type': 'string'}
INTEGER = {'type': 'integer'}
BOOLEAN = {'type': 'boolean'}
OBJECT = {'type': 'object', 'additionalProperties': True}
STRINGS = {'type': 'array', 'items': STRING}
REVISION = {'type': 'integer', 'minimum': 0, 'description': 'Revision of the loaded /config, /settings or /decoders snapshot; one global CAS. Missing, boolean, noninteger or stale => 409.'}
DECODER_OPTIONS = {
    'description': 'New/changed ENS/SNS decoder options are method-specific closed objects (or JSON-object text; '
                   'null/blank means defaults). Unknown fields and malformed values reject before persistence '
                   'or precheck lookup. Unchanged saved target identity/method/raw options may retain opaque '
                   'legacy JSON. This state-dependent exception is not expressible as a fresh-input schema. '
                   'See docs/API.md; the runtime validator is authoritative.',
}
DECODER_STEPS = {'type': 'array', 'minItems': 1, 'maxItems': 12, 'items': OBJECT,
                 'description': 'New/changed definitions and every preview enforce op-specific fields/types/values '
                                'and a 2000-character aggregate bound. Unchanged saved name/kind/steps retain '
                                'legacy opaque fields subject to historical safety bounds and compilation.'}
DHT_OPTIONS = {
    'type': 'object', 'additionalProperties': False,
    'description': 'Bounded read-only IPv4 BEP44 lookup; only get/find_node, no publication or C2 contact.',
    'properties': {
        'duration': {'type': 'number', 'minimum': 0.05, 'maximum': 60, 'default': 30},
        'max_queries': {'type': 'integer', 'minimum': 1, 'maximum': 128, 'default': 128},
        'timeout': {'type': 'number', 'minimum': 0.02, 'maximum': 5, 'default': 2.5},
        'rate': {'type': 'number', 'minimum': 0.1, 'maximum': 5, 'default': 4},
        'concurrency': {'type': 'integer', 'minimum': 1, 'maximum': 4, 'default': 4},
        'max_nodes': {'type': 'integer', 'minimum': 1, 'maximum': 512, 'default': 512},
        'bootstraps': {'type': 'array', 'minItems': 1, 'maxItems': 8,
                       'items': {'type': 'string', 'maxLength': 260},
                       'description': 'Public bootstrap host:port; no URLs, private or noncanonical IPv4 literals.'},
    },
}
ENS_WATCH = {'properties': {'type': {'const': 'ENS'}, 'ens_decode': {'const': 'hex_xor32_ipv4'}},
             'required': ['type', 'ens_decode']}
RECORD_STATE = {'enum': ['candidate', 'parked']}
VERIFY_RECORD_STATE = {'enum': [*RECORD_STATE['enum'], 'invalid']}
RECORD_OPTIONS = {
    'type': 'object', 'required': ['key_u32'], 'additionalProperties': False,
    'properties': {'key_u32': {'oneOf': [
        {'type': 'integer', 'minimum': 0, 'maximum': 4294967295},
        {'type': 'string', 'pattern': '^0x[0-9A-Fa-f]{8}$', 'maxLength': 10},
    ]}},
}


def _target_conditions(name_field):
    # Precheck uses domain; saved entries and the suggested domain_object use name.
    watch: dict[str, Any] = {'required': ['ens_text_key'], 'properties': {
        name_field: {'type': 'string', 'maxLength': 128,
                     'pattern': r'^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[Ee][Tt][Hh]$'},
        'ens_text_key': {'type': 'string', 'pattern': '^[A-Za-z0-9_.-]{1,64}$'},
        'ens_node': {'const': ''}, 'ens_resolver': {'const': ''}, 'ens_xor_byte': {'const': ''},
        'ens_options': {'anyOf': [{'type': 'object', 'maxProperties': 0}, {'type': 'null'},
                                 {'type': 'string', 'pattern': r'^\s*(?:\{\s*\})?\s*$'}]},
    }}
    if name_field == 'domain':
        watch['not'] = {'required': ['ens_rpc_url']}
    record = copy.deepcopy(watch)
    record['required'].append('ens_options')
    record['properties'].update(ens_xor_byte=False, ens_options={'oneOf': [RECORD_OPTIONS,
        {'type': 'string', 'pattern': r'^\s*\{', 'description': 'JSON text of the same closed options object.'}]})
    return [
        {'if': {'properties': {'type': {'const': 'DHT'}}, 'required': ['type']},
         'then': {'required': ['dht_public_key']}},
        {'if': ENS_WATCH, 'then': watch},
        {'if': {'required': ['type', 'ens_decode'], 'properties': {
            'type': {'const': 'ENS'}, 'ens_decode': {'const': RECORD_METHOD}}}, 'then': record},
        {'if': {'required': ['type'], 'properties': {'type': {'const': 'SNS'}}},
         'then': {'properties': {field: {'not': {'const': RECORD_METHOD}} for field in ('ens_decode', 'sns_decode')}}},
    ]


DNS_VIEW_FIELDS = {
    'resolver_group_id': {**STRING, 'pattern': r'^[a-z0-9][a-z0-9_-]{0,31}(?![\s\S])',
                          'description': 'Opt-in DNS view identity with normalized name and RR type.'},
    'resolver_servers': {'type': 'array', 'minItems': 1, 'maxItems': 64, 'uniqueItems': True,
                         'items': {**STRING, 'not': {'pattern': '%'},
                                   'anyOf': [{'format': 'ipv4'}, {'format': 'ipv6'}]},
                         'description': 'Explicit subset of approved servers. Every row of one group must agree.'},
}
NO_VIEW_FIELDS = {'not': {'pattern': '^resolver_'}}
DOMAIN = {
    'type': 'object', 'required': ['name'], 'additionalProperties': True,
    'propertyNames': {'anyOf': [NO_VIEW_FIELDS, {'enum': list(DNS_VIEW_FIELDS)}]},
    'properties': {
        **DNS_VIEW_FIELDS,
        'name': STRING, 'type': {'type': 'string', 'description': 'DNS record type (A, AAAA, TXT, MX, CNAME, NS, SOA, SRV, CAA, etc.), ENS, SNS, DHT or RPC. DHT/RPC name is a display label.'},
        **{name: STRING for name in ('txt_decode', 'a_decode', 'a_xor_key', 'ens_node', 'ens_resolver',
                                    'ens_xor_byte', 'sns_decode')},
        'ens_text_key': {**STRING, 'description': 'Case-sensitive record key. Preserve it on round trips. Required for hex_xor32_ipv4.'},
        'ens_decode': {**STRING, 'description': 'See GET /decoders. hex_xor32_ipv4 is ENS-only: ASCII .eth name (max 128), explicit key, saved RPC, no node/resolver/XOR/option overrides. Not authentication.'},
        'ens_options': DECODER_OPTIONS, 'sns_options': DECODER_OPTIONS,
        'dht_public_key': {'type': 'string', 'pattern': '^[0-9A-Fa-f]{64}$',
                           'description': 'Unsalted BEP44 Ed25519 public key, not a credential. Required for DHT.'},
        'dht_options': DHT_OPTIONS,
        'rpc_profile': {'type': 'string', 'enum': ['polygon_aes_gcm_v1'], 'default': 'polygon_aes_gcm_v1',
                        'description': 'Read-only fixed Polygon eth_call profile with AES-128-GCM authentication. Built-in public providers; no arbitrary URLs or C2 contact.'},
    },
    'allOf': _target_conditions('name'),
    'dependentRequired': {'resolver_group_id': ['resolver_servers'], 'resolver_servers': ['resolver_group_id']},
    'if': {'required': ['resolver_group_id']},
    'then': {'required': ['type'], 'properties': {
        'type': {'pattern': r'^(?:[Aa]|[Tt][Xx][Tt]|[Aa]{4})(?![\s\S])'},
        'name': {'maxLength': 254, 'pattern': r'^[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*\.?(?![\s\S])',
                 'description': 'Escaped view history filename must fit in 255 bytes including .json.'},
    }},
}
FORCE_TARGET = {**DOMAIN, 'dependentRequired': {'resolver_servers': ['resolver_group_id']}}
DOMAINS = {'type': 'array', 'items': {'oneOf': [STRING, DOMAIN]},
           'description': 'Complete list, not an append. Preserve identities/options. Removal deletes active history, not retained IP aggregates or quarantine.'}
IP_INPUT = {'oneOf': [{**STRING, 'minLength': 1}, {**STRINGS, 'minItems': 1}],
            'description': 'IP strings separated by whitespace, commas, semicolons or |. Up to 20000 tokens and 10000 unique valid IPs.',
            'examples': [['192.0.2.1', '192.0.2.2']]}


def obj(properties, required=()):
    result = {'type': 'object', 'properties': properties, 'additionalProperties': True}
    if required:
        result['required'] = list(required)
    return result


AUDIT_FILTERS = {
    **{key: STRING for key in ('user_id', 'action', 'outcome', 'target')},
    'since': {'type': 'number', 'description': 'UTC epoch seconds'},
    'until': {'type': 'number', 'description': 'UTC epoch seconds'},
    'limit': {'type': 'integer', 'minimum': 1, 'maximum': 1000, 'default': 50},
    'offset': {'type': 'integer', 'minimum': 0, 'maximum': 10000000, 'default': 0},
}
RELATIONSHIP = obj({
    'ips': IP_INPUT, 'include_vt': {'type': 'boolean', 'default': True},
    'lookback_days': {'type': 'integer', 'minimum': 0, 'maximum': 365, 'default': 30},

    'vt_budget': {'type': 'integer', 'minimum': 0, 'maximum': 5000, 'default': 2000},
    'vt_workers': {'type': 'integer', 'minimum': 1, 'maximum': 32, 'default': 8},
    'top_pairs': {'type': 'integer', 'minimum': 1, 'maximum': 5000, 'default': 200},
    'min_score': {'type': 'integer', 'minimum': 0, 'maximum': 100, 'default': 40},
    'max_neighbors_per_ip': {**INTEGER, 'minimum': 1, 'maximum': 200, 'default': 30},
    'candidate_limit': {**INTEGER, 'minimum': 1000, 'maximum': 2000000, 'default': 500000},
    'candidate_work_limit': {**INTEGER, 'minimum': 1, 'maximum': 5000000,
                             'description': 'Defaults to min(candidate_limit * 8, 2000000).'},
    'bucket_max': {**INTEGER, 'minimum': 50, 'maximum': 2000, 'default': 450},
    'pair_gate_enabled': {**BOOLEAN, 'default': True},
    'pair_gate_strong_min': {**INTEGER, 'minimum': 0, 'maximum': 3, 'default': 1},
    'pair_gate_mid_min': {**INTEGER, 'minimum': 0, 'maximum': 5, 'default': 2},
    'pair_gate_fallback_score': {**INTEGER, 'minimum': 0, 'maximum': 100,
                                 'description': 'Defaults to max(min_score, 55).'},
    'bucket_overflow_mode': {'enum': ['truncate', 'skip'], 'default': 'truncate'},
}, ('ips',))
CONFIG = obj({
    'revision': REVISION, 'domains': DOMAINS, 'servers': {'type': 'array', 'items': STRING, 'maxItems': 64},
    'interval': {'type': 'integer', 'minimum': 1, 'maximum': 86400},
    'max_workers': {'type': 'integer', 'minimum': 1, 'maximum': 64},
    'ens_rpc_url': {'type': 'string', 'writeOnly': True}, 'DEFAULT_SNS_PROXY_HOSTS': {**STRINGS, 'writeOnly': True},
    'clear_fields': {'type': 'array', 'items': {'enum': ['ens_rpc_url', 'DEFAULT_SNS_PROXY_HOSTS']}},
    'custom_decoders': {'type': 'array', 'items': OBJECT, 'maxItems': MAX_CUSTOM_DECODERS},
    'custom_a_decoders': {'type': 'array', 'items': OBJECT, 'maxItems': MAX_CUSTOM_DECODERS},
}, ('revision',))
DECODER = obj({'revision': REVISION, 'name': STRING, 'decoder_type': {'enum': ['TXT', 'A'], 'default': 'TXT'},
               'steps': DECODER_STEPS}, ('revision', 'name', 'steps'))
BODIES: dict[str, dict[str, Any]] = {
    '/ai/settings': AI_SETTINGS_REQUEST,
    '/ai/jobs': AI_REQUEST,
    '/ai/jobs/{job_id}/cancel': AI_EMPTY,
    '/delivery-resend/preview': PREVIEW_REQUEST_SCHEMA,
    '/delivery-resend': CONFIRM_REQUEST_SCHEMA,
    '/teams/test': TEAMS_TEST_REQUEST,
    '/auth/login': obj({'username': STRING, 'password': {'type': 'string', 'writeOnly': True}}, ('username', 'password')),
    '/auth/logout': obj({}),
    '/auth/password': obj({key: {'type': 'string', 'writeOnly': True} for key in ('current_password', 'new_password')},
                          ('current_password', 'new_password')),
    '/auth/sessions/revoke': obj({'session_id': {'type': ['string', 'null'],
        'description': 'Supply sessions[].id for one session. Missing or null revokes ALL own sessions including this one.'}}),
    '/config': CONFIG,
    '/settings': obj({'revision': REVISION, 'alerts': obj({
        **{key: {**STRING, 'writeOnly': True} for key in ('vt_api_key', 'api_key', 'misp_url', 'teams_webhook')},
        'misp_ca_bundle': {**STRING, 'writeOnly': True, 'description': 'Absolute server-side PEM CA file, up to 2 MiB. Blank preserves the saved value.'},
        'vt_cache_ttl_days': {**INTEGER, 'minimum': 1, 'maximum': 3650},
        'misp_remove_on_absent': BOOLEAN, 'push_event_id': {'oneOf': [STRING, INTEGER]},
    }), 'clear_fields': {'type': 'array', 'items': {'enum': [
        'vt_api_key', 'api_key', 'misp_key', 'misp_url', 'misp_ca_bundle', 'teams_webhook',
        'DEFAULT_SNS_PROXY_HOSTS', 'DEFAULT_SOLAR_PROXY_HOSTS']}}}, ('revision', 'alerts')),
    '/resolve': obj({'domains': {**DOMAINS, 'minItems': 1, 'maxItems': 64,
                                'items': {'oneOf': [STRING, FORCE_TARGET]},
                                'description': 'Subset of configured targets, NOT a config replacement. Copy typed entries from GET /config. DNS views may omit resolver_servers; if supplied, match saved membership.'},
                     'domain': {**STRING, 'minLength': 1},
                     'servers': {'type': 'array', 'items': STRING, 'maxItems': 64,
                                 'description': 'Configured DNS resolver subset. DHT/RPC use their logical provider independently; ENS/SNS require chain providers. These targets may use an empty DNS subset; DNS targets require a configured resolver.'}}),
    '/ip': obj({'ip': STRING}, ('ip',)),
    '/analyze': obj({'domain': STRING, 'txt': STRING, 'sample': STRING}, ('domain',)),
    '/domain-precheck': obj({**{k: v for k, v in DOMAIN['properties'].items() if k != 'name' and k not in DNS_VIEW_FIELDS}, 'domain': STRING,
                             'type': {'enum': ['AUTO', 'A', 'TXT', 'ENS', 'SNS', 'DHT', 'RPC'], 'default': 'AUTO'},
                             'servers': {'oneOf': [STRING, STRINGS], 'description': 'DNS only. Defaults to configured servers; an empty selection falls back to public resolvers. Not an offline mode.'},
                             'ens_rpc_url': {'type': 'string', 'writeOnly': True},
                             'include_vt': {'type': 'boolean', 'default': True}, 'analyze_decoders': {**BOOLEAN, 'default': False},
                             'vt_mode': {'enum': ['inline', 'prepare'], 'default': 'inline',
                                         'description': 'prepare returns DNS/decoder facts plus a bounded full-IP VT plan without VT calls or job admission.'},
                             'decoder_top_n': {**INTEGER, 'minimum': 1, 'maximum': 50, 'default': 8},
                             'vt_lookup_budget': {**INTEGER, 'minimum': 0, 'maximum': 5000, 'default': 200},
                             'vt_workers': {**INTEGER, 'minimum': 1, 'maximum': 32, 'default': 8}}, ('domain',)),
    '/domain-precheck/vt-jobs': obj({'ips': {'type': 'array', 'items': {'type': 'string', 'format': 'ipv4', 'maxLength': 15}, 'maxItems': 5000},
                                    'budget': {'type': 'integer', 'minimum': 0, 'maximum': 5000},
                                    'workers': {'type': 'integer', 'minimum': 1, 'maximum': 32}}, ('ips', 'budget', 'workers')),
    '/domain-precheck/vt-jobs/{job_id}/cancel': obj({}),
    '/ip-list-analysis': obj({'ips': IP_INPUT,
                              'include_vt': {'type': 'boolean', 'default': True},
                              'row_limit': {**INTEGER, 'minimum': 100, 'maximum': 5000, 'default': 1500},
                              'vt_lookup_budget': {**INTEGER, 'minimum': 0, 'maximum': 5000, 'default': 1200},
                              'vt_workers': {**INTEGER, 'minimum': 1, 'maximum': 32, 'default': 8}}, ('ips',)),
    '/ip-relationship-analysis': RELATIONSHIP,
    '/ip-relationship-jobs': obj({**RELATIONSHIP['properties'], 'misp_event_id': {'oneOf': [STRING, INTEGER]}}, ('ips',)),
    '/ip-relationship-jobs/{job_id}/cancel': obj({}),
    '/decoders/custom': DECODER,
    '/decoders/custom/preview': obj({'steps': {**DECODER_STEPS,
                                              'description': 'Always fresh strict op-specific admission; no saved-definition exception. <=12 steps and <=2000 aggregate value characters.'},
                                    'sample': {**STRING, 'maxLength': 2048, 'description': 'Also limited to 2048 UTF-8 bytes. Empty input validates steps only.'},
                                    'decoder_type': {'enum': ['TXT', 'A'], 'default': 'TXT'}}, ('steps',)),
    '/misp/search': obj({'value': STRING}, ('value',)),
    '/misp/event-ips': obj({'event_id': {'oneOf': [INTEGER, STRING], 'description': 'Omitted: configured alerts.push_event_id.'}}),
    '/admin/users': obj({'username': STRING, 'password': {'type': 'string', 'writeOnly': True},
                         'role': {'enum': ['admin', 'operator', 'viewer'], 'default': 'viewer'}}, ('username', 'password')),
    '/admin/users/{user_id}/update': obj({'role': {'enum': ['admin', 'operator', 'viewer']}, 'active': BOOLEAN}),
    '/admin/users/{user_id}/reset': obj({'password': {'type': 'string', 'writeOnly': True}}, ('password',)),
    '/admin/users/{user_id}/revoke': obj({}),
    '/admin/audit/export': obj(AUDIT_FILTERS),
}
BODIES['/resolve']['anyOf'] = [{'required': ['domains']}, {'required': ['domain']}]
for _path in ('/resolve', '/domain-precheck'):
    BODIES[_path]['propertyNames'] = NO_VIEW_FIELDS
CONFIG['propertyNames'] = {'not': {'enum': [*DNS_VIEW_FIELDS, 'resolver_groups', 'dns_view_revisions']}}
BODIES['/domain-precheck']['allOf'] = _target_conditions('domain')
BODIES['/admin/users/{user_id}/update'].update(minProperties=1, additionalProperties=False)
BODIES['/analyze']['anyOf'] = [{'required': ['txt']}, {'required': ['sample']}]
for _path in ('/domain-precheck/vt-jobs', '/domain-precheck/vt-jobs/{job_id}/cancel'):
    BODIES[_path]['additionalProperties'] = False
QUERIES: dict[str, dict[str, dict]] = {
    '/results': {'aggregate': {'type': 'boolean', 'default': False}, 'include_raw': BOOLEAN,
                 'history_scope': {**BOOLEAN, 'description': 'Request a scope for local /history-search (sync only).'}},
    '/history-search': {'scope': STRING, 'q': {**STRING, 'minLength': 1, 'maxLength': 1024},
                        'cursor': {**STRING, 'description': 'Omit initially. Use next_cursor with the same scope and query.'}},
    '/history': {'domain': STRING}, '/ip': {'ip': STRING},
    '/ips': {'since': {'type': 'integer', 'description': 'Relative age in seconds, NOT an epoch timestamp.'},
             'offset': {'type': 'integer', 'minimum': 0, 'maximum': 10000000, 'default': 0},
             'limit': {'type': 'integer', 'minimum': 1, 'maximum': 5000, 'default': 500},
             'include_vt': {'enum': ['0', '1'], 'default': '0'},
             'vt_budget': {**INTEGER, 'minimum': 0, 'maximum': 5000,
                           'description': 'Live default: page limit. Prepared enrichment admission defaults to 200; set explicitly to control cost.'},
             'vt_workers': {**INTEGER, 'minimum': 1, 'maximum': 32, 'default': 8, 'description': 'Live synchronous VT only.'},
             'vt_mode': {'enum': ['sync', 'background'], 'default': 'sync',
                         'description': 'background returns published reports and bounded enrichment admission status without waiting for VT.'}},
    '/domain-analysis': {'include_vt': {'enum': ['0', '1'], 'default': '1'},
                         'vt_mode': {'enum': ['sync', 'background'], 'default': 'sync'},
                         'vt_budget': {'type': 'integer', 'minimum': 0, 'maximum': 5000, 'default': 200,
                                       'description': 'Background enrichment only. This does NOT limit synchronous domain enrichment.'}},
    '/ip-relationship-jobs/{job_id}': {'result': {'enum': ['0', '1'], 'default': '0'}},
    '/misp/search': {'value': STRING},
    '/auth/activity': AUDIT_FILTERS, '/admin/audit': AUDIT_FILTERS,
}
PREPARED_PATHS = ('/results', '/ips', '/domain-analysis')
for _path in PREPARED_PATHS:
    QUERIES[_path].update({
        'read_mode': {'enum': ['sync', 'background'], 'default': 'sync',
                      'description': 'background reads prepared snapshots; 202 is not empty success. See docs/API.md.'},
        'if_version': {'type': 'string', 'description': 'Opaque view_version for this exact query; unchanged responses omit row data.'},
    })
    if _path != '/ips':
        QUERIES[_path]['q'] = {**STRING, 'maxLength': 253, 'description': 'Prepared mode only: domain name substring.'}
    QUERIES[_path].setdefault('offset', {'type': 'integer', 'minimum': 0, 'maximum': 10000000, 'default': 0})
    QUERIES[_path].setdefault('limit', {'type': 'integer', 'minimum': 1, 'maximum': 200, 'default': 100})
QUERIES['/ips']['valid_only'] = {'type': 'boolean', 'default': False, 'description': 'Filter before prepared pagination.'}
QUERIES['/ips']['limit']['description'] = 'Legacy: max 5000/default 500. Prepared: max 200/default 100, further reduced by byte budget.'
DESCRIPTIONS = {
    '/ai/settings': 'Admin-only provider settings, including disabled startup. GET is secret-free; POST uses the '
                    'global revision CAS and a closed nonempty settings patch. Missing/malformed revision is 400; '
                    'stale revision is 409. Bearer key is write-only outbound provider authentication, not web login. '
                    'Omitted/blank key keeps the same destination binding; changed provider/base URL/endpoint policy '
                    'requires explicit replacement or clear_fields. Native Ollama and OpenAI-compatible profiles '
                    'have distinct fields; URL/key/candidate semantics are additionally checked at runtime. '
                    'Save performs no discovery or inference. Applied/ready is local configuration, not provider '
                    'connectivity. Existing calls retain physical ownership; stale results are fenced and quarantine '
                    'is never cleared. A committed-but-unapplied receipt reports warnings; unknown audit/transport '
                    'outcomes require explicit GET reconciliation, never automatic POST retry. The success receipt '
                    'waits for completion audit. Legacy /ai/settings has matching GET/POST behavior; no PATCH.',
    '/ai/status': 'Admin/operator-only startup configuration/capacity, no model request. No session touch. active_job identifies only this user AND session, never another session even for admins. Disabled by default.',
    '/ai/jobs': 'Optional assistance, not required for external REST control. decoder_suggest: admin only; relationship_pair/delivery: operator or admin. Closed 16 KiB request, no endpoint/model/prompt overrides. One worker, two queued, one unfinished per user. 120-second original deadline, no automatic retries. Pair requires an eligible completed non-MISP relationship job submitted in this same user session. Validation samples never reach generation. 202 is admission, not completion.',
    '/ai/jobs/{job_id}': 'Originating user AND session only, including administrators. No session touch. In-memory job/result can expire or be revoked. Result usable only when completed and audit_status=success; pending audit is not accepted success. Complete envelope<=32KiB. Terminal retention: 600 s / 32 records / 1 MiB aggregate. Source ownership and configured-secret publication are rechecked.',
    '/ai/jobs/{job_id}/cancel': 'Explicit publication cancellation. Queued cancellation can be confirmed; running cancellation drains the native request and remains pending until physical settlement. Unknown provider settlement blocks new inference durably across restart. This endpoint never stops, unloads or kills the provider; no auto cancellation on browser navigation.',
    '/delivery-resend/preview': 'Admin-only preview of current saved managed IPs for one saved target and selected Teams/MISP channels. Unique JSON keys; body <=4096 bytes. No live lookup or provider calls. Last-good data is not proof of freshness/reachability. Ready creates an actor-bound 300-second in-memory intent (capacity 128), not delivery. Over 256 IPs or the configured unit budget is refused, never truncated. See docs/DELIVERY_RESEND.md.',
    '/delivery-resend': 'Admin-only explicit confirmation of exactly the actor-bound preview token. Revalidates configuration, source and destination bindings before atomic durable admission of all channels. Queued is not provider ACK or human receipt. Same actor/token yields already_queued without new work. 30-second per-target cooldown, bounded durable markers (256, 24-hour retention). Pending/blocked work is not reset. No history deletion, automatic retry or arbitrary destinations. Unknown or transport failure must not be interpreted as no commit. See docs/DELIVERY_RESEND.md.',
    '/teams/test': 'Admin-only explicit real Teams test using saved, applied settings at the supplied revision; no draft credentials or message. One in-flight request and a 30-second cooldown after an admitted send. No queued alert replay, ledger/diagnostic-history change, or automatic retry. Accepted means provider acceptance, not human receipt. Timeout/transport failure can mean unknown delivery. See docs/TEAMS_TEST.md.',
    '/delivery-diagnostics': 'Admin/operator-only cached diagnostics (version 1), at most 32768 bytes. No ledger or provider reads. Recent failures retain at most ten terminal failure groups, not cumulative counts; items is each group size. Details may be unknown. Observed response bytes and attribute counts are lower bounds on truncated reads. storage_error is the latest volatile process incident, not necessarily active. Failed items are not automatically replayed. 503 means missing or invalid cache.',
    '/delivery-health': 'Admin/operator-only cached local delivery health, at most 4096 bytes. Observation policy is continue. A 200 response may describe degraded storage, missed notifications or incomplete accounting; it is not a delivery ACK. No provider requests. 503 means the health owner is absent or its cache is invalid. missed_total counts durable destination-item obligations never admitted; missed_unpersisted is the known volatile increment. Incomplete accounting is a lower bound, not zero loss.',
    '/': 'Discover the versioned API. No process start/stop or arbitrary shell execution API is provided.',
    '/openapi.json': 'Read this OpenAPI document. Requires an authenticated account.',
    '/config': 'Read or merge configuration. Writes require revision. domains replaces the entire list; removing a target deletes active history but not IP archives or quarantine. Operator writes may contain ONLY domains and revision. PATCH and POST are equivalent (not JSON Patch).',
    '/settings': 'Admin-only alert/integration settings. GET returns settings.alerts and revision. Writes merge alerts. Secret values are blank on reads, configured flags indicate presence; blank writes preserve secrets, clear_fields explicitly removes them.',
    '/results': 'Read current results/results_agg/domain_meta. aggregate=1 omits raw results unless include_raw=1. Observed values are not a maliciousness verdict.',
    '/domains': 'Read domains with resolving/last_ts/samples and NXDOMAIN state. resolving is a historical observation hint, not a current health guarantee.',
    '/history': 'Read history for an exact storage-name domain. Preserve bracketed ENS/SNS and DNS view identities; URL-encode query values.',
    '/history-search': 'Search old, new and legacy values of currently listed targets in order. '
                       'Use /results?aggregate=1&history_scope=1. Up to 50 matches, 128 targets, 2048 events '
                       'and 1 MiB per page. A page may be empty with a continuation. failed_targets is per page. '
                       'Restart on 409; requires both results and history read permissions.',
    '/ips': 'Read paginated stored IP rows (ips,ips_total_count,ips_displayed_count,ips_offset,ips_limit,ips_truncated). include_vt=1 performs external enrichment, needs operator/admin and CSRF.',
    '/ip': 'GET: read IP-related history/current observations. POST: search only current observations (matches).',
    '/domain-analysis': 'Read grouped domain analysis. DEFAULT include_vt=1 can cause external lookups. Live synchronous VT does not honor vt_budget.',
    '/resolve': 'Queue force-resolve for configured targets/servers only. Supply domains OR domain (A shorthand). 200 requested=true means accepted, NOT completed. Correlate job_id with /auth/activity action=force.resolve and target=job_id (outcome=completed or failure), then read /results and /history. May trigger configured alerts/MISP writes.',
    '/analyze': 'Analyze supplied TXT locally with registered decoders. Requires domain and txt (or sample); no DNS lookup. Use non-sensitive samples: the server may log input excerpts.',
    '/domain-precheck': 'Run DNS/ENS/SNS/DHT/RPC queries before registration; does not add a monitoring target. DHT/RPC disable VT and decoder sweeps; RPC reads a fixed Polygon AES-GCM C2 profile without contacting C2. Other types DEFAULT include_vt=true; prefer false unless external sharing is authorized. AUTO queries TXT+A. Inspect by_server errors/can_add; HTTP 200 and can_add do not prove a successful lookup. vt_lookup_budget only bounds decoder-candidate sweep, not initial selected-IP enrichment.',
    '/domain-precheck/vt-jobs': 'Operator/admin explicit optional VT enrichment. Closed 128 KiB request, at most 5000 raw IPv4 tokens. Nonglobal addresses are skipped; one deduplicated budget covers selected and candidate IPs. 202 is admission, not completion. Four shared workers/eight retained jobs; requested workers are capped by the shared pool. Logical deadline at most 20 seconds; late physical callbacks remain accounted. Fixed cooldown, no within-job retry. No DNS re-query or automatic registration.',
    '/domain-precheck/vt-jobs/{job_id}': 'Originating user AND session only, including administrators. Read bounded VT progress/results without admitting more work. completed/partial/cancelled are terminal. pending counts unresolved coverage, not necessarily queued work; running counts actual physical custody. Retired records expire after 120 seconds and may be evicted earlier for capacity. Retained result limit 1 MiB/job and 4 MiB aggregate. Missing/expired/foreign job is 404, never empty success.',
    '/domain-precheck/vt-jobs/{job_id}/cancel': 'Originating user AND session only. Stop queued dispatch/publication, not native provider execution. cancellation_complete is false while callbacks drain. A terminal result is not changed by a later cancel. No automatic retry.',
    '/ip-list-analysis': 'Supply ips, not attributes. DEFAULT include_vt=true. For an approved MISP import, pass the ips array from /misp/event-ips. Check invalid_count, ips_truncated and VT coverage; no offset pagination.',
    '/ip-relationship-analysis': 'Synchronous relationship analysis; prefer async jobs. At least one valid IP required. IP input limits: 20000 tokens, 10000 unique valid IPs. Set include_vt=false for no VT lookup.',
    '/ip-relationship-jobs': 'Requires a valid IP. VT defaults on. 202 is acceptance, not completion. Poll the returned job_id; do not resubmit. misp_event_id fetches MISP even if include_vt=false. Capture and poll in one session for subsequent optional AI pair explanation.',
    '/ip-relationship-jobs/{job_id}': 'Poll own job (admin may inspect any). result=1 includes result on completed or failed. Check status_code, error, result.quality and audit_status: completed may still be pending audit; recorded confirms audit, not full coverage. Results can expire or be evicted; 404 is not success.',
    '/ip-relationship-jobs/{job_id}/cancel': 'Request cancellation of own job. Running work may not stop immediately; read back status. Do not infer cancellation from HTTP success alone.',
    '/decoders': 'Read a consistent decoder catalog with built-in names, custom definitions, and the global configuration revision.',
    '/decoders/custom': 'GET returns DSL capabilities, not the catalog. Admin POST creates (name conflicts fail), PUT upserts, DELETE removes by name/decoder_type. All mutations require the revision of the loaded catalog, sharing config/settings CAS. Referenced decoder deletion fails 400. Validate and compile before atomic file replace; failure leaves the previous definition callable. Success acknowledges the committed revision and catalog, plus sanitized post-commit warnings. Do not automatically retry 409 or reinterpret warnings as rollback.',
    '/decoders/custom/preview': 'Admin-only local preview of constrained decoder DSL, not arbitrary Python. Inspect decoded_count and error as well as HTTP status.',
    '/misp/search': 'External MISP lookup by value; requires operator/admin and CSRF even on GET. Prefer POST to avoid URL logs. HTTPS verifies the configured CA or system trust; redirects are not followed.',
    '/misp/event-ips': 'Fetch IPs and context for a MISP event ID. External read; no implicit event write.',
    '/auth/csrf': 'Unauthenticated: creates td_pre cookie and CSRF for login. Authenticated: returns session CSRF. Keep cookies; tokens are not API keys.',
    '/auth/login': 'First GET /auth/csrf, retain td_pre cookie, then send Origin and X-CSRF-Token. Returns user,csrf_token and sets td_session cookie. No Bearer/API-key authentication.',
    '/auth/me': 'Read user, csrf_token and audit_available. must_change_password restricts work until password change and re-login.',
    '/auth/logout': 'Revoke current session and expire its cookie.',
    '/auth/password': 'Change own password; revokes all sessions. Re-login before further operations.',
    '/auth/activity': 'Read own audit events,total,limit,offset. Any supplied user_id is overridden with authenticated identity.',
    '/auth/sessions': 'List own session metadata, never raw session tokens.',
    '/auth/sessions/revoke': 'Pass a verified sessions[].id as session_id. Omitted or null means ALL own sessions; never default to {}. Read back the list; ok alone does not prove an ID matched.',
    '/admin/users': 'Admin list/create accounts. Created accounts require password change before use.',
    '/admin/users/{user_id}/update': 'Admin change role/active; only these fields permitted. Protects last active administrator.',
    '/admin/users/{user_id}/reset': 'Admin reset password and revoke sessions; user must change password.',
    '/admin/users/{user_id}/revoke': 'Admin revoke all sessions belonging to user_id.',
    '/admin/audit': 'Admin read bounded audit pages. Timestamps and since/until are UTC epoch seconds.',
    '/admin/audit/export': 'Admin export ONE bounded JSONL page; X-Total-Count and X-Next-Offset allow continuation. Not a JSON object.',
}


USER = obj({'id': STRING, 'username': STRING, 'role': {'enum': ['admin', 'operator', 'viewer']},
            'active': BOOLEAN, 'must_change_password': BOOLEAN}, ('id', 'username', 'role'))
INVALID_SAVED_RECORD = obj({'ens_decode': {'const': RECORD_METHOD},
                            'ens_options': {'const': {'invalid_record': True}}}, ('ens_decode', 'ens_options'))
READ_DOMAINS = {'type': 'array', 'items': {'anyOf': [STRING, DOMAIN, INVALID_SAVED_RECORD]},
                'description': 'A saved invalid_record marker requires explicit repair before resubmitting.'}
CONFIG_READ = obj({'revision': REVISION, 'domains': READ_DOMAINS, 'domain_metadata': OBJECT,
                   'servers': STRINGS, 'interval': {'type': ['integer', 'null']}, 'max_workers': INTEGER, 'configured': OBJECT},
                  ('revision', 'domains', 'servers'))
JOB_ID = {**STRING, 'pattern': '^[a-f0-9]{32}$'}
RECORDS = {'type': 'array', 'items': OBJECT}
NULLABLE_STRING = {'type': ['string', 'null']}
NULLABLE_NUMBER = {'type': ['number', 'null']}
NULLABLE_OBJECT = {'type': ['object', 'null']}
OK = obj({'status': {'const': 'ok'}}, ('status',))
USER_RESULT = obj({'user': USER}, ('user',))
SESSION = obj({'id': STRING, 'current': BOOLEAN, 'created_at': {'type': 'number'},
               'last_seen': {'type': 'number'}, 'expires': {'type': 'number'}}, ('id', 'current'))
AUDIT_EVENT = obj({'action': STRING, 'outcome': STRING, 'target': NULLABLE_STRING, 'request_id': NULLABLE_STRING,
                   'job_id': NULLABLE_STRING, 'ts': {'type': 'number'}, 'details': OBJECT}, ('action', 'outcome'))
MISP_SEARCH = obj({'status': {'const': 'ok'}, 'query': STRING, 'type_attribute': NULLABLE_STRING,
                   'count': INTEGER, 'attributes': RECORDS}, ('status', 'query', 'count', 'attributes'))
WATCH = obj({'name': STRING, 'text_key': STRING}, ('name', 'text_key'))
SERVER_SNAPSHOT = obj({
    'raw_a_values': {'type': 'array', 'maxItems': RAW_A_LIMIT, 'uniqueItems': True,
                     'items': {'type': 'string', 'format': 'ipv4'},
                     'description': 'Original set before A transformation. [] is observed empty, not missing.'},
    'raw_a_ts': {**INTEGER, 'minimum': 0, 'exclusiveMaximum': 2**53,
                 'description': 'Retention time of A evidence, independent of the managed snapshot ts.'},
    'raw_a_omitted': {'const': True},
    'raw_a_count': {**INTEGER, 'exclusiveMinimum': RAW_A_LIMIT, 'exclusiveMaximum': 2**53},
})
SERVER_SNAPSHOT.update({
    'if': {'anyOf': [{'required': [k]} for k in SERVER_SNAPSHOT['properties']]},
    'then': {'required': ['raw_a_ts', 'a_decode'], 'properties': {'type': {'const': 'A'}},
             'oneOf': [{'required': ['raw_a_values'], 'properties': {'raw_a_omitted': False, 'raw_a_count': False}},
                       {'required': ['raw_a_omitted', 'raw_a_count'], 'properties': {'raw_a_values': False}}]},
})
SERVER_MAP = {'type': 'object', 'additionalProperties': SERVER_SNAPSHOT}
HISTORY = obj({'current': SERVER_MAP, 'events': {'type': 'array', 'items': obj({
    'old': SERVER_SNAPSHOT, 'new': SERVER_SNAPSHOT,
})}})
AGGREGATE = obj({
    'managed_a_ips': {**STRINGS, 'description': 'Managed A addresses only in mixed-type results. Do not treat TXT values as IPs.'},
    'managed_aaaa_ips': {**STRINGS, 'description': 'AAAA addresses only in mixed-type results. Do not treat TXT values as IPs.'},
    'type': STRING, 'record_types': STRINGS, 'ts': INTEGER, 'servers': STRINGS,
    'values': STRINGS, 'decoded_ips': STRINGS, 'decoded_endpoints': STRINGS, 'method_summary': STRING,
    'ens_watch': WATCH, 'record_state': RECORD_STATE, 'dht_sequences': STRINGS, 'dht_record': OBJECT, 'rpc_record': OBJECT,
}, ('type', 'values', 'decoded_ips', 'ts'))
DOMAIN_META = obj({
    'dns_error_only_active': BOOLEAN,
    'nxdomain_active': BOOLEAN, 'dht_observation': OBJECT, 'rpc_observation': OBJECT,
    'ens_watch_attempt': obj({'status': {'enum': ['ok', 'error']}, 'observed_at': INTEGER,
                              'reason': NULLABLE_STRING}, ('status', 'observed_at', 'reason')),
})
IP_ROW = obj({'ip': STRING, 'domains': STRINGS, 'record_types': STRINGS, 'decoders': STRINGS,
              'change_timestamps': {'type': 'array', 'items': INTEGER, 'maxItems': 16},
              'count': INTEGER, 'last_ts': {'type': 'number'}, 'valid': BOOLEAN, 'vt': NULLABLE_OBJECT},
             ('ip', 'domains', 'count', 'last_ts', 'valid'))
DOMAIN_ROW = obj({
    'domain': STRING, 'record_types': STRINGS, 'resolving': BOOLEAN, 'last_ts': INTEGER,
    'resolved_ips': STRINGS, 'decoded_ips': STRINGS, 'as_summary': RECORDS,
    'ip_rows': {'type': 'array', 'items': obj({'role': {'enum': ['resolved', 'decoded']},
                                               'ip': STRING, 'vt': NULLABLE_OBJECT}, ('role', 'ip', 'vt'))},
    'ip_rows_total': INTEGER, 'ip_rows_offset': INTEGER, 'ip_rows_truncated': BOOLEAN,
}, ('domain', 'ip_rows', 'resolved_ips', 'decoded_ips', 'as_summary'))
VT_PLAN = obj({
    'version': {'const': 1}, 'status': {'enum': ['ready', 'disabled', 'unavailable']},
    'reason': {'enum': [None, 'plan_limit', 'vt_lookup_not_available']}, 'candidates': RECORDS,
    **BODIES['/domain-precheck/vt-jobs']['properties'],
}, ('version', 'status', 'reason', 'ips', 'budget', 'workers', 'candidates'))
PRECHECK = obj({
    'status': {'const': 'ok'}, 'domain': STRING, 'requested_type': STRING, 'selected_type': STRING,
    'detected_types': STRINGS, 'servers': STRINGS, 'can_add': BOOLEAN, 'domain_object': DOMAIN,
    'record_state': VERIFY_RECORD_STATE,
    'by_server': {'type': 'array', 'items': obj({'server': STRING, 'type': STRING, 'status': STRING,
                  'record_state': VERIFY_RECORD_STATE,
                  'error': NULLABLE_STRING, 'values': STRINGS, 'managed_ips': STRINGS}, ('server', 'status', 'type'))},
    'resolved_ips': STRINGS, 'managed_ips': STRINGS, 'decoded_endpoints': STRINGS, 'ip_rows': RECORDS,
    'decoder_candidates': RECORDS, 'notes': STRINGS, 'ens_watch': WATCH,
    'dht_record': NULLABLE_OBJECT, 'dht_observation': OBJECT, 'rpc_record': NULLABLE_OBJECT,
    'rpc_observation': NULLABLE_OBJECT, 'include_vt': BOOLEAN, 'vt_enabled': BOOLEAN,
    'vt_unavailable_reason': NULLABLE_STRING, 'vt_plan': VT_PLAN,
    'timings': obj({key: {'type': 'number'} for key in ('dns_ms', 'analysis_ms', 'total_ms')}),
}, ('status', 'domain', 'selected_type', 'can_add', 'domain_object', 'by_server', 'managed_ips', 'include_vt'))
IP_LIST_RESULT = obj({
    'valid_count': INTEGER, 'invalid_count': INTEGER, 'invalid_inputs': STRINGS, 'hints': RECORDS,
    'ips': {'type': 'array', 'items': obj({'ip': STRING, 'scope': STRING, 'vt_eligible': BOOLEAN,
            'vt_source': STRING, 'vt': NULLABLE_OBJECT}, ('ip', 'vt_source', 'vt'))},
    'ips_total_count': INTEGER, 'ips_displayed_count': INTEGER, 'ips_truncated': BOOLEAN,
    'include_vt': BOOLEAN, 'vt_enabled': BOOLEAN, 'vt_lookup_attempted': INTEGER, 'vt_missing_count': INTEGER,
    'vt_eligible_count': INTEGER, 'vt_skipped_non_global': INTEGER, 'row_limit': INTEGER,
    **{name: RECORDS for name in ('as_summary', 'country_summary', 'as_country_summary', 'csp_summary')},
    **{name: BOOLEAN for name in ('as_summary_truncated', 'country_summary_truncated', 'as_country_summary_truncated')},
}, ('ips', 'valid_count', 'invalid_count', 'ips_total_count', 'ips_displayed_count', 'ips_truncated', 'vt_enabled'))
RELATIONSHIP_RESULT = obj({
    'status': {'const': 'ok'}, 'valid_count': INTEGER, 'invalid_count': INTEGER, 'invalid_inputs': STRINGS,
    'pair_count': INTEGER, 'clusters': RECORDS, 'analysis_window': OBJECT, 'ip_features': OBJECT,
    'pairs': {'type': 'array', 'items': obj({'a': STRING, 'b': STRING, 'score': INTEGER,
              'relationship_strength': INTEGER, 'evidence': RECORDS,
              'assessment': obj({'verdict': STRING, 'confidence': OBJECT})},
              ('a', 'b', 'relationship_strength', 'assessment'))},
    'quality': obj({'analysis_complete': BOOLEAN, 'candidate_analysis_complete': BOOLEAN,
                    'enrichment_complete': BOOLEAN, 'local_context_truncated': BOOLEAN,
                    'vt_report_coverage': {'type': 'number'}, 'warning_codes': STRINGS},
                   ('analysis_complete', 'candidate_analysis_complete', 'enrichment_complete', 'warning_codes')),
}, ('status', 'pairs', 'clusters', 'quality', 'invalid_count'))
JOB_STATUS = {'enum': ['queued', 'running', 'completed', 'failed', 'cancelled']}
JOB = obj({
    'job_id': JOB_ID, 'status': JOB_STATUS, 'created_at': {'type': 'number'}, 'done_at': NULLABLE_NUMBER,
    'status_code': {'type': ['integer', 'null']}, 'error': NULLABLE_STRING,
    'audit_status': {'enum': ['pending', 'recorded', 'failed', 'not_configured']},
    'result': {'anyOf': [RELATIONSHIP_RESULT, obj({'error': STRING}, ('error',)), {'type': 'null'}]},
}, ('job_id', 'status', 'status_code', 'error', 'audit_status'))
JOB_CANCEL = obj({'job_id': JOB_ID, 'status': {'const': 'cancelled'}, 'cancelled': {'const': True}},
                 ('job_id', 'status', 'cancelled'))
JOB_CANCEL_CONFLICT = obj({'job_id': JOB_ID, 'status': JOB_STATUS, 'cancelled': {'const': False},
                           'reason': {'enum': ['already_running', 'already_finished']}},
                          ('job_id', 'status', 'cancelled', 'reason'))
DECODER_CATALOG = obj({
    'revision': REVISION, 'decoders': STRINGS, 'a_decoders': STRINGS, 'ens_decoders': STRINGS,
    **{key: {'type': 'array', 'items': OBJECT} for key in ('custom', 'custom_a', 'custom_all')},
}, ('revision', 'decoders', 'a_decoders', 'ens_decoders', 'custom', 'custom_a', 'custom_all'))
WARNINGS = {'type': 'array', 'items': STRING, 'description': 'Sanitized post-commit application/cleanup warnings. The revision is committed; these are not rollback or retry instructions.'}
READ_RESPONSES = {
    '/': obj({'name': {'const': 'TraceDNS'}, 'api_version': {'const': 'v1'}, 'base_path': {'const': PREFIX},
              'openapi': {'const': PREFIX + '/openapi.json'}, 'authentication': STRING,
              'legacy_routes_supported': BOOLEAN}, ('api_version', 'base_path', 'openapi')),
    '/openapi.json': obj({'openapi': STRING, 'info': OBJECT, 'servers': RECORDS, 'paths': OBJECT,
                          'components': OBJECT}, ('openapi', 'info', 'paths')),
    '/decoders/custom': obj({'allowed_ops': STRINGS, 'decoder_types': STRINGS}, ('allowed_ops', 'decoder_types')),
    '/misp/search': MISP_SEARCH,
    '/domain-analysis': obj({'domains': {'type': 'array', 'items': DOMAIN_ROW}, 'include_vt': BOOLEAN,
                             'domains_total_count': INTEGER, 'enrichment': OBJECT}, ('domains', 'include_vt')),
    '/ai/settings': AI_SETTINGS_GET,
    '/ai/status': AI_STATUS,
    '/ai/jobs/{job_id}': AI_JOB,
    '/delivery-health': HEALTH_SCHEMA,
    '/delivery-diagnostics': DIAGNOSTICS_SCHEMA,
    '/decoders': DECODER_CATALOG,
    '/auth/csrf': obj({'csrf_token': STRING}, ('csrf_token',)),
    '/auth/me': obj({'user': USER, 'csrf_token': STRING, 'audit_available': BOOLEAN}, ('user', 'csrf_token', 'audit_available')),
    '/auth/sessions': obj({'sessions': {'type': 'array', 'items': SESSION}}, ('sessions',)),
    '/config': CONFIG_READ,
    '/settings': obj({'settings': obj({'alerts': OBJECT}, ('alerts',)), 'revision': REVISION}, ('settings', 'revision')),
    '/history-search': obj({'scope': STRING, 'next_cursor': NULLABLE_STRING,
                            'matches': {'type': 'array', 'maxItems': 50, 'items': OBJECT},
                            **{key: INTEGER for key in ('scanned_events', 'scanned_targets', 'completed_targets',
                                                       'total_targets', 'failed_targets')}},
                           ('scope', 'next_cursor', 'matches', 'scanned_events', 'scanned_targets',
                            'completed_targets', 'total_targets', 'failed_targets')),
    '/results': obj({'results': {'type': 'object', 'additionalProperties': SERVER_MAP}, 'results_total_count': INTEGER,
                     'history_scope': STRING,
                     'results_agg': {'type': 'object', 'additionalProperties': AGGREGATE},
                     'domain_meta': {'type': 'object', 'additionalProperties': DOMAIN_META}}, ('results_agg', 'domain_meta')),
    '/domains': obj({'domains': {'type': 'array', 'items': obj({
        'name': {**STRING, 'description': 'Exact storage name for /history; not a config target object.'},
        'type': STRING, 'resolving': BOOLEAN, 'last_ts': {'type': 'number'}, 'samples': STRINGS,
        'servers': STRINGS, 'nxdomain_active': BOOLEAN, 'nxdomain_since': INTEGER,
    }, ('name', 'resolving', 'last_ts'))}}, ('domains',)),
    '/history': obj({'domain': STRING, 'history': HISTORY}, ('domain', 'history')),
    '/ips': obj({'ips': {'type': 'array', 'items': IP_ROW}, 'all_ips_total_count': INTEGER, 'enrichment': OBJECT,
                 **{key: INTEGER for key in ('ips_total_count', 'ips_displayed_count', 'ips_offset', 'ips_limit')},
                 'ips_truncated': BOOLEAN, 'include_vt': BOOLEAN},
                ('ips', 'ips_total_count', 'ips_displayed_count', 'ips_offset', 'ips_limit', 'ips_truncated')),
    '/ip': obj({'ip': STRING, 'matches': {'type': 'array', 'items': OBJECT}}, ('ip', 'matches')),
    '/ip-relationship-jobs/{job_id}': JOB,
    '/admin/users': obj({'users': {'type': 'array', 'items': USER}}, ('users',)),
    **{path: obj({'events': {'type': 'array', 'items': AUDIT_EVENT}, 'total': INTEGER,
                  'limit': INTEGER, 'offset': INTEGER}, ('events', 'total', 'limit', 'offset'))
       for path in ('/auth/activity', '/admin/audit')},
}
WRITE_RESPONSES = {
    '/auth/logout': OK,
    '/auth/password': OK,
    '/auth/sessions/revoke': OK,
    '/admin/users/{user_id}/update': USER_RESULT,
    '/admin/users/{user_id}/reset': USER_RESULT,
    '/admin/users/{user_id}/revoke': OK,
    '/admin/audit/export': STRING,  # One NDJSON page, not application/json.
    '/ip': obj({'status': {'enum': ['found', 'ok']}, 'ip': STRING, 'domain': STRING, 'matches': RECORDS},
               ('status', 'ip', 'matches')),
    '/analyze': obj({'domain': STRING, 'sample': STRING, 'analysis': OBJECT, 'best': NULLABLE_STRING,
                    'best_score': INTEGER, 'best_metrics': OBJECT}, ('domain', 'sample', 'analysis', 'best', 'best_score')),
    '/domain-precheck': PRECHECK,
    '/ip-list-analysis': IP_LIST_RESULT,
    '/ip-relationship-analysis': RELATIONSHIP_RESULT,
    '/ip-relationship-jobs/{job_id}/cancel': JOB_CANCEL,
    '/decoders/custom/preview': obj({'status': {'const': 'ok'}, 'error': STRING,
                                    'decoded': {**STRINGS, 'maxItems': 64}, 'decoded_count': INTEGER},
                                   ('status', 'decoded', 'decoded_count')),
    '/misp/search': MISP_SEARCH,
    '/misp/event-ips': obj({'status': {'const': 'ok'}, 'event_id': INTEGER, 'event_info': NULLABLE_STRING,
                            'attribute_count': INTEGER, 'count': INTEGER, 'ips': STRINGS, 'invalid_values': STRINGS,
                            'misp_context': OBJECT}, ('status', 'event_id', 'count', 'ips', 'misp_context')),
    '/ai/settings': AI_SETTINGS_POST,
    '/ai/jobs': AI_JOB,
    '/ai/jobs/{job_id}/cancel': AI_CANCEL,
    '/delivery-resend/preview': PREVIEW_RESULT_SCHEMA,
    '/delivery-resend': CONFIRM_RESULT_SCHEMA,
    '/teams/test': TEAMS_TEST_RESULT,
    '/auth/login': obj({'user': USER, 'csrf_token': STRING}, ('user', 'csrf_token')),
    '/config': obj({'status': STRING, 'revision': REVISION, 'config': CONFIG_READ, 'warnings': WARNINGS}, ('status', 'revision', 'config', 'warnings')),
    '/settings': obj({'status': STRING, 'revision': REVISION, 'alerts': OBJECT, 'warnings': WARNINGS}, ('status', 'revision', 'alerts', 'warnings')),
    '/decoders/custom': obj({'status': STRING, 'revision': REVISION, 'catalog': DECODER_CATALOG,
                            'warnings': WARNINGS, 'decoder_type': {'enum': ['TXT', 'A']},
                            **{key: STRING for key in ('registered', 'updated', 'removed')}},
                           ('status', 'revision', 'catalog', 'warnings', 'decoder_type')),
    '/resolve': obj({'status': {'const': 'ok'}, 'requested': {'const': True}, 'job_id': JOB_ID}, ('status', 'requested', 'job_id')),
    '/ip-relationship-jobs': obj({'status': {'const': 'queued'}, 'job_id': JOB_ID}, ('status', 'job_id')),
    '/admin/users': USER_RESULT,
}


def _vt_object(properties, required=None):
    return {**obj(properties, tuple(properties) if required is None else required), 'additionalProperties': False}


VT_REPORT = _vt_object({
    **{name: {'type': 'integer', 'minimum': 0, 'maximum': 2**63 - 1}
       for name in ('malicious', 'suspicious', 'harmless', 'undetected', 'last_analysis_date', 'asn')},
    'as_owner': {'type': 'string', 'maxLength': 256}, 'country': {'type': 'string', 'maxLength': 8},
}, ('malicious', 'suspicious'))
VT_JOB = _vt_object({
    'job_id': {'type': 'string', 'pattern': '^[a-f0-9]{32}$'},
    'status': {'enum': ['queued', 'running', 'completed', 'partial', 'cancelled']},
    'reason': {'enum': [None, 'budget', 'ineligible', 'unavailable', 'timeout', 'result_limit', 'cancelled', 'shutdown']},
    'remaining_ms': {'type': 'integer', 'minimum': 0, 'maximum': 20000},
    'counts': _vt_object({name: {'type': 'integer', 'minimum': 0, 'maximum': 5000} for name in
                         ('requested', 'eligible', 'budget', 'selected', 'attempted', 'completed',
                          'pending', 'failed', 'omitted', 'skipped', 'running')}),
    'reports': {'type': 'object', 'maxProperties': 5000, 'additionalProperties': VT_REPORT},
    'errors': _vt_object({name: {'type': 'integer', 'minimum': 0, 'maximum': 5000} for name in
                         ('disabled', 'timeout', 'rate_limited', 'unauthorized', 'not_found', 'upstream_error',
                          'invalid_response', 'response_too_large', 'cache_busy', 'unavailable')}, ()),
    'timings': _vt_object({name: {'type': 'number', 'minimum': 0, 'maximum': 1_000_000_000} for name in
                          ('elapsed_ms', 'lookup_ms', 'cache_wait_ms', 'inflight_wait_ms', 'flush_ms')}),
    'cancellation_requested': BOOLEAN, 'cancellation_complete': BOOLEAN,
})
READ_RESPONSES['/domain-precheck/vt-jobs/{job_id}'] = VT_JOB
WRITE_RESPONSES['/domain-precheck/vt-jobs'] = VT_JOB
WRITE_RESPONSES['/domain-precheck/vt-jobs/{job_id}/cancel'] = VT_JOB
DESCRIPTIONS['/domain-precheck'] += (' For A/AUTO an explicit nonblank a_xor_key with missing or none a_decode implies xor32_ipv4.'
    ' Raw-only transformed A input is excluded from inline and prepared VT work.'
    ' This is the legacy inline contract. vt_mode=prepare instead returns '
    'DNS/decoder facts, fixed phase timings and a bounded vt_plan without calling VT or creating a job. '
    'Only with approval and a ready nonempty plan, submit exactly ips, budget and workers from vt_plan '
    'to /domain-precheck/vt-jobs for one shared selected/candidate budget; '
    'its polling never repeats DNS. Plan overflow is unavailable/plan_limit, not a clean VT result.')


def roles(path, method):
    if path == '/ai/settings':
        return ['admin']
    if path.startswith(('/ai/', '/domain-precheck/vt-jobs')):
        return ['operator', 'admin']
    if path.startswith('/admin/') or path in RESEND_PATHS or path in ('/settings', '/teams/test') or (path.startswith('/decoders/custom') and method != 'GET'):
        return ['admin']
    if path.startswith('/auth/') or path in ('/', '/openapi.json'):
        return ['viewer', 'operator', 'admin']
    if method != 'GET' or path in ('/delivery-health', '/delivery-diagnostics') or path.startswith(('/ip-relationship-', '/misp/')):
        return ['operator', 'admin']
    return ['viewer', 'operator', 'admin']


def _prepared_response(path, rows):
    unit = {'/results': 'domains', '/ips': 'ips', '/domain-analysis': 'ip_rows'}[path]
    page = obj({
        'offset': INTEGER, 'limit': INTEGER, 'displayed': INTEGER, 'total': INTEGER, 'unit': {'const': unit},
        'next_offset': {'type': ['integer', 'null'], 'description': 'Follow this value verbatim. Null ends this view.'},
        'previous_offset': {'type': ['integer', 'null']},
    }, ('offset', 'limit', 'displayed', 'total', 'unit', 'next_offset', 'previous_offset'))
    if unit == 'ip_rows':
        page['properties']['domains_total'] = INTEGER
    metadata = {
        'view_version': STRING, 'page': page,
        'snapshot': obj({'ready': {'const': True}, 'stale': BOOLEAN, 'status': STRING, 'version': INTEGER,
                         'generated_at': NULLABLE_NUMBER, 'error_code': NULLABLE_STRING}, ('ready', 'stale')),
    }
    # Live and prepared rows share fields. Only a prepared read has the metadata trio.
    data = obj({**rows['properties'], **metadata}, rows['required'])
    data['not'] = {'required': ['unchanged']}
    data['dependentRequired'] = {key: [other for other in metadata if other != key] for key in metadata}
    unchanged = obj({**metadata, 'unchanged': {'const': True}, 'enrichment': OBJECT}, (*metadata, 'unchanged'))
    unchanged['additionalProperties'] = False
    return {'oneOf': [data, unchanged]}


def _operation_responses(path, method) -> dict[str, dict[str, Any]]:
    # Require an explicit success contract for every mounted operation.
    schema = (READ_RESPONSES if method == 'GET' else WRITE_RESPONSES)[path]
    if path in ('/ip-relationship-jobs', '/ai/jobs', '/domain-precheck/vt-jobs'):
        success = '202'
    elif path == '/admin/users' and method == 'POST':
        success = '201'
    else:
        success = '200'
    if path in PREPARED_PATHS:
        schema = _prepared_response(path, schema)
    if path == '/delivery-health':
        schema = {'oneOf': [HEALTH_SCHEMA, PROGRESS_SCHEMA]}
    result: dict[str, Any] = {
        'description': 'Accepted' if success == '202' else 'Success',
        'content': {'application/json': {'schema': schema}},
    }
    if path == '/admin/audit/export':
        result = {
            'description': 'One JSONL page. Fix until before exporting: the export itself adds audit entries. '
                           'Stop when next offset reaches total or fails to advance.',
            'headers': {name: {'schema': INTEGER} for name in ('X-Total-Count', 'X-Next-Offset')},
            'content': {'application/x-ndjson': {'schema': schema}},
        }
    errors = {
        400: 'Invalid request', 401: 'Authentication required',
        403: 'Role, CSRF, origin, host or password-change restriction',
        404: 'Unknown route/resource or expired/inaccessible job', 405: 'Method not allowed',
        409: 'Revision conflict', 413: 'Body too large', 429: 'Login or queue capacity limit',
        500: 'Internal failure', 503: 'Service/audit unavailable',
    }
    if path == '/history-search':
        errors[409] = 'List generation changed; restart search.'
        errors[422] = 'History page exceeds its response limit.'
    if path == '/ip-relationship-jobs':
        errors[502] = 'Requested MISP context could not be fetched.'
    return {success: result, **{
        str(code): {'description': text, 'content': {'application/json': {'schema': {'$ref': '#/components/schemas/Error'}}}}
        for code, text in errors.items()
    }}


def openapi_document():
    """Build a fresh document so per-response redaction cannot alter later calls."""
    paths = {}
    for path, methods in ROUTES.items():
        paths[path] = {}
        for method in methods:
            operation: dict[str, Any] = {
                'operationId': method.lower() + '_' + (path.strip('/').replace('/', '_').replace('-', '_').replace('.', '_').replace('{', '').replace('}', '') or 'discovery'),
                'summary': method + ' ' + path,
                'description': DESCRIPTIONS[path],
                'responses': _operation_responses(path, method),
            }
            if path not in ('/auth/csrf', '/auth/login'):
                operation['x-roles'] = roles(path, method)
            if path.startswith(('/auth/', '/admin/')) and method != 'GET':
                operation['x-max-body-bytes'] = 16384
            if path.startswith(('/ai/jobs', '/domain-precheck/vt-jobs')):
                operation['x-job-access'] = 'user_and_session'
            elif path.startswith('/ip-relationship-jobs'):
                operation['x-job-access'] = 'user_or_admin'
            if path == '/ai/jobs':
                operation['x-roles-by-kind'] = {'decoder_suggest': ['admin'], 'relationship_pair': ['operator', 'admin'],
                                                'delivery': ['operator', 'admin']}
            if path == '/config' and method != 'GET':
                operation['x-operator-fields'] = ['revision', 'domains']
            if path in ('/auth/csrf', '/auth/login'):
                cookie = ('td_pre for a new login (600 seconds); an existing session gets its own CSRF token.'
                          if method == 'GET' else 'Store td_session, discard td_pre and replace the pre-login CSRF token.')
                operation['responses']['200']['headers'] = {'Set-Cookie': {'schema': STRING, 'description': cookie}}
            # Framing/body limits precede JSON dispatch; worker saturation can be an empty 503.
            for status in ('400', '413'):
                operation['responses'][status]['content']['text/plain'] = {'schema': STRING}
            operation['responses']['503']['description'] += '; worker saturation may return an empty body'
            if path.startswith('/domain-precheck/vt-jobs'):
                operation['x-max-body-bytes'] = 131072
                operation['x-max-retained-result-bytes'] = 1048576
            if path.startswith('/ai/'):
                operation['x-max-body-bytes'] = 16384
                operation['x-max-response-bytes'] = 32768
                for status in ('400', '404', '409', '413', '422', '429', '502', '503', '504'):
                    operation['responses'][status] = {
                        'description': 'Closed AI refusal or shared security/framing failure. Never automatically retry mutations.',
                        'content': {'application/json': {'schema': {'anyOf': [AI_ERROR, {'$ref': '#/components/schemas/Error'}]}}}}
                for status in ('400', '413'):
                    operation['responses'][status]['content']['text/plain'] = {'schema': STRING}
                operation['responses']['503']['description'] += ' Worker saturation may return an empty body.'
            if path == '/ai/settings':
                operation['x-max-response-bytes'] = 16384
                for status in ('400', '409', '413', '500', '503'):
                    operation['responses'][status] = {
                        'description': 'Closed settings refusal or shared security/framing failure. A failed or '
                                       'lost response does not prove rollback; reconcile with GET, never retry POST automatically.',
                        'content': {'application/json': {'schema': {
                            'anyOf': [AI_SETTINGS_ERROR, {'$ref': '#/components/schemas/Error'}]}}}}
                for status in ('400', '413'):
                    operation['responses'][status]['content']['text/plain'] = {'schema': STRING}
                operation['responses']['503']['description'] += ' Worker saturation may return an empty body.'
            if path in RESEND_PATHS:
                result_schema = PREVIEW_RESULT_SCHEMA if path.endswith('/preview') else CONFIRM_RESULT_SCHEMA
                operation['x-max-body-bytes'] = 4096
                for status, text in (('400', 'Invalid closed request'), ('404', 'Target not found'),
                                     ('409', 'Preview/source/configuration/destination conflict; not admitted'),
                                     ('429', 'Preview capacity or target cooldown; no automatic retry'),
                                     ('503', 'Unavailable or unknown admission; security/audit may also be unavailable; worker saturation may return an empty body')):
                    operation['responses'][status]['description'] = text
                    operation['responses'][status]['content']['application/json']['schema'] = {
                        'anyOf': [result_schema, {'$ref': '#/components/schemas/Error'}]}
                operation['responses']['429']['headers'] = {'Retry-After': {
                    'description': 'Only when bounded retry_after is present. Never automatically resend.',
                    'schema': {'type': 'integer', 'minimum': 0, 'maximum': 30}}}
                if path == '/delivery-resend':
                    operation['responses']['200']['description'] = 'Already queued: original counts, no new work'
                    operation['responses']['202'] = {'description': 'Durably queued, not delivered',
                        'content': {'application/json': {'schema': result_schema}}}
            if path in PREPARED_PATHS and method == 'GET':
                operation['description'] += ' read_mode=background is bounded to 200 display units and 1 MiB; follow page.next_offset. Domain display units are IP-role rows (empty domain counts one).'
                operation['responses']['202'] = {
                    'description': 'Snapshot not ready. Keep prior rows marked stale; do not treat as empty success.',
                    'content': {'application/json': {'schema': obj({'snapshot': obj({
                        'ready': {'const': False}, 'stale': BOOLEAN, 'status': STRING, 'error_code': NULLABLE_STRING,
                    }, ('ready',))}, ('snapshot',))}},
                }
                operation['responses']['422'] = {'description': 'A complete entry cannot fit the prepared response budget; use explicit legacy JSON download.',
                    'content': {'application/json': {'schema': {'$ref': '#/components/schemas/Error'}}}}
            if path == '/delivery-health':
                operation['parameters'] = [{
                    'name': 'progress', 'in': 'query', 'required': False,
                    'schema': {'type': 'string', 'enum': ['1']},
                    'description': 'Opt in to closed progress version 1. Duplicate/invalid selectors return 400. Omit for the exact legacy shape.'}]
            if path == '/teams/test':
                for status, text in (('409', 'Not sent: saved/applied configuration conflict; reload settings'),
                                     ('429', 'Not sent: test in progress or cooldown; no automatic retry'),
                                     ('502', 'Send failed or delivery unknown; check Teams before another test'),
                                     ('503', 'Runtime unavailable; security/audit or worker capacity may also be unavailable')):
                    schema = TEAMS_TEST_RESULT if status != '503' else {
                        'anyOf': [TEAMS_TEST_RESULT, {'$ref': '#/components/schemas/Error'}]}
                    operation['responses'][status] = {
                        'description': text,
                        'content': {'application/json': {'schema': schema}}}
                operation['responses']['503']['description'] += '; worker saturation may return an empty body'
                operation['responses']['429']['headers'] = {'Retry-After': {
                    'description': 'Seconds, only when retry_after is present; do not automatically resend.',
                    'schema': {'type': 'integer', 'minimum': 0, 'maximum': 30}}}
            if path == '/ip-relationship-jobs/{job_id}/cancel':
                operation['responses']['409']['description'] = 'Already running or already finished; cancelled=false'
                operation['responses']['409']['content']['application/json']['schema'] = JOB_CANCEL_CONFLICT
            params = operation.get('parameters', [])
            for token, pattern in PATTERNS.items():
                if token in path:
                    params.append({'name': token[1:-1], 'in': 'path', 'required': True,
                                   'schema': {'type': 'string', 'pattern': '^' + pattern + '$'}})
            if method == 'GET':
                for key, schema in QUERIES.get(path, {}).items():
                    required = path in ('/history', '/ip', '/misp/search') or (path == '/history-search' and key != 'cursor')
                    params.append({'name': key, 'in': 'query', 'required': required, 'schema': schema})
            else:
                params.append({'name': 'Origin', 'in': 'header', 'required': True, 'schema': STRING,
                               'description': 'Exact server public origin, scheme + authority; no path.'})
                body = BODIES[path]
                if path == '/decoders/custom' and method == 'DELETE':
                    body = obj({'revision': REVISION, 'name': STRING, 'decoder_type': {'enum': ['TXT', 'A'], 'default': 'TXT'}}, ('revision', 'name'))
                media: dict[str, Any] = {'schema': body}
                if path in ('/ip-list-analysis', '/ip-relationship-analysis', '/ip-relationship-jobs'):
                    media['example'] = {'ips': ['192.0.2.1', '192.0.2.2'], 'include_vt': False}
                elif path == '/domain-precheck':
                    media['example'] = {'domain': 'example.test', 'type': 'A', 'include_vt': False, 'vt_mode': 'prepare'}
                operation['requestBody'] = {'required': True, 'content': {'application/json': media}}
                operation['security'] = [{'session': [], 'csrf': []}]
            if path == '/auth/csrf':
                operation['security'] = []
            elif path == '/auth/login':
                operation['security'] = [{'prelogin': [], 'csrf': []}]
            elif path == '/misp/search':
                operation['security'] = [{'session': [], 'csrf': []}]
            if path == '/auth/me':
                params.append({'name': 'X-TraceDNS-Activity', 'in': 'header', 'required': False,
                               'schema': {'type': 'string', 'const': '1'},
                               'description': 'Only for real interactive activity, not polling. Requires session CSRF.'})
            if path in ('/ips', '/domain-analysis'):
                operation['x-include-vt-access'] = {'roles': ['operator', 'admin'], 'security': [{'session': [], 'csrf': []}]}
                operation['description'] += ' Use the literal query value include_vt=0 for stored-only access. Enrichment requires operator/admin and session CSRF, also in background mode.'
            if params:
                operation['parameters'] = params
            paths[path][method.lower()] = operation
    return copy.deepcopy({
        'openapi': '3.1.0',
        'info': {'title': 'TraceDNS REST API', 'version': '1.0.0',
                 'description': 'Paths are relative to /api/v1. Authenticate before discovery. Inspect security, x-roles, x-include-vt-access and x-job-access before dispatch. Never automatically replay writes. Versioned facade over existing UI services. HTTPS required remotely. Cookie/CSRF authentication and existing RBAC/audit are shared. No CORS, Bearer tokens or process-control endpoint. See docs/API.md and SKILL.md.'},
        'servers': [{'url': PREFIX}], 'security': [{'session': []}], 'paths': paths,
        'components': {
            'securitySchemes': {
                'session': {'type': 'apiKey', 'in': 'cookie', 'name': 'td_session'},
                'prelogin': {'type': 'apiKey', 'in': 'cookie', 'name': 'td_pre'},
                'csrf': {'type': 'apiKey', 'in': 'header', 'name': 'X-CSRF-Token'},
            },
            'schemas': {'Domain': DOMAIN, 'Error': obj({'error': STRING, 'request_id': STRING, 'revision': INTEGER}, ('error',))},
        },
    })


if __name__ == '__main__':
    import json
    print(json.dumps(openapi_document(), ensure_ascii=False, indent=2, sort_keys=True))
