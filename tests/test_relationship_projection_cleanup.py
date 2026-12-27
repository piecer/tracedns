"""Characterize presentation-only extraction; parent owns RED/GREEN execution."""
from collections import UserDict
from copy import deepcopy
import importlib
from pathlib import Path
import subprocess
import sys

import pytest


# Explicit baseline expectations, not a second implementation of the classifier.
CSP_CASES = [
    ("amazon", "Amazon AWS", True, ("amazon", "amazon.com", "aws")),
    ("google", "Google Cloud", True, ("google", "gcp", "google cloud")),
    ("microsoft", "Microsoft Azure", True, ("microsoft", "azure")),
    ("cloudflare", "Cloudflare", True, ("cloudflare",)),
    ("oracle", "Oracle Cloud", True, ("oracle", "oci")),
    ("alibaba", "Alibaba Cloud", True, ("alibaba", "aliyun")),
    ("tencent", "Tencent Cloud", True, ("tencent",)),
    ("akamai", "Akamai/Linode", False, ("akamai", "linode")),
    ("digitalocean", "DigitalOcean", False, ("digitalocean",)),
    ("ovh", "OVHcloud", False, ("ovh", "ovhcloud")),
]
UNKNOWN = {"csp": "other", "csp_label": "Other/Unknown", "csp_major": False}


@pytest.fixture(params=["legacy_ip", "legacy_relationship", "shared"])
def classify(request):
    # Delay imports so collection still succeeds before the new leaf exists.
    if request.param == "legacy_ip":
        return importlib.import_module("tracedns.ip_list")._classify_csp
    if request.param == "legacy_relationship":
        return importlib.import_module("http_api.relationship_handlers")._classify_csp
    return importlib.import_module("tracedns.csp").classify_csp


@pytest.mark.parametrize("package", ["tracedns/__init__.py", "__init__.py"])
def test_csp_leaf_import_boundary_and_aliases(package):
    code = '''
import importlib
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('tracedns', sys.argv[1])
pkg = sys.modules['tracedns'] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)
prefix = 'tracedns.' if sys.argv[1] == '__init__.py' else ''
leaf_name = prefix + 'tracedns.csp'
allowed = {'tracedns', 'tracedns.tracedns', leaf_name}
root = Path.cwd()
project_roots = {p.stem for p in root.glob('*.py')}
project_roots.update(p.name for p in root.iterdir() if p.is_dir())

class NoAdapters:
    def find_spec(self, fullname, path=None, target=None):
        if fullname in allowed:
            return None
        if fullname.split('.')[0] in project_roots:
            raise AssertionError('leaf imported application dependency: ' + fullname)

blocker = NoAdapters()
sys.meta_path.insert(0, blocker)
leaf = importlib.import_module(leaf_name)
assert Path(leaf.__file__).resolve() == root / 'tracedns' / 'csp.py'
assert leaf.classify_csp(' AWS ') == {
    'csp': 'amazon', 'csp_label': 'Amazon AWS', 'csp_major': True,
}
sys.meta_path.remove(blocker)
from http_api import relationship_handlers as rh
ip_list = importlib.import_module(prefix + 'tracedns.ip_list')
assert rh._classify_csp is leaf.classify_csp
assert ip_list._classify_csp is leaf.classify_csp
'''
    result = subprocess.run(
        [sys.executable, "-B", "-S", "-c", code, package],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("csp,label,major,needles", CSP_CASES)
def test_csp_values_and_key_order(classify, csp, label, major, needles):
    expected = {"csp": csp, "csp_label": label, "csp_major": major}
    for needle in needles:
        result = classify(" \t" + needle.upper() + "\n")
        assert result == expected
        assert list(result) == ["csp", "csp_label", "csp_major"]
        assert result["csp_major"] is major


@pytest.mark.parametrize("index", range(len(CSP_CASES)))
def test_csp_first_rule_wins_even_when_its_name_is_last(classify, index):
    csp, label, major, _ = CSP_CASES[index]
    owner = " / ".join(case[0] for case in reversed(CSP_CASES[index:]))
    assert classify(owner) == {"csp": csp, "csp_label": label, "csp_major": major}


@pytest.mark.parametrize("owner", [None, False, 0, 0.0, "", " \t\n", [], {}, True, 7, "unlisted provider"])
def test_csp_unknown_values(classify, owner):
    result = classify(owner)
    assert result == UNKNOWN
    assert list(result) == ["csp", "csp_label", "csp_major"]


@pytest.mark.parametrize("owner,csp", [(b"AWS", "amazon"), (["gcp"], "google"), ("claws", "amazon"), ("social", "oracle")])
def test_csp_keeps_string_coercion_and_substring_matching(classify, owner, csp):
    assert classify(owner)["csp"] == csp


@pytest.mark.parametrize("owner", [None, "unlisted provider", "AWS", "OVH"])
def test_csp_returns_fresh_dicts(classify, owner):
    first = classify(owner)
    second = classify(owner)
    expected = dict(second)
    assert first is not second
    first.clear()
    assert second == expected
    assert classify(owner) == expected


@pytest.mark.parametrize(
    "mode,error,events,csp",
    [
        ("truthy", None, ["bool", "str"], "google"),
        ("falsey", None, ["bool"], "other"),
        ("bool_error", ValueError, ["bool"], None),
        ("bool_invalid", TypeError, ["bool"], None),
        ("str_error", RuntimeError, ["bool", "str"], None),
        ("str_invalid", TypeError, ["bool", "str"], None),
    ],
)
def test_csp_coercion_order_and_exceptions(classify, mode, error, events, csp):
    seen = []
    marker = ValueError("truth conversion") if mode == "bool_error" else RuntimeError("string conversion")

    class Owner:
        def __bool__(self):
            seen.append("bool")
            if mode == "bool_error":
                raise marker
            if mode == "bool_invalid":
                return 1
            return mode != "falsey"

        def __str__(self):
            seen.append("str")
            if mode in {"falsey", "str_error"}:
                raise marker
            if mode == "str_invalid":
                return None
            return "  GCP  "

    if error is None:
        assert classify(Owner())["csp"] == csp
    else:
        with pytest.raises(error) as caught:
            classify(Owner())
        assert type(caught.value) is error
        if mode in {"bool_error", "str_error"}:
            assert caught.value is marker
    assert seen == events


def test_csp_adapters_keep_independent_module_patch_seams(monkeypatch):
    from http_api import relationship_handlers as rh
    from tracedns import ip_list

    seen = []

    def first(owner):
        seen.append(("ip", owner))
        monkeypatch.setattr(ip_list, "_classify_csp", lambda value: {"csp": "next"})
        return {"csp": "patched", "csp_label": "Patched", "csp_major": False}

    def relationship(owner):
        seen.append(("relationship", owner))
        return {"csp": "relationship", "csp_label": "Relationship", "csp_major": True}

    monkeypatch.setattr(ip_list, "_classify_csp", first)
    monkeypatch.setattr(rh, "_classify_csp", relationship)
    ip = "192.0.2.1"
    report = {"as_owner": "AWS"}
    assert ip_list._project_row(ip, "private", False, report, "report")["csp"] == "patched"
    assert ip_list._project_row(ip, "private", False, report, "report")["csp"] == "next"
    features, _, _ = rh._relationship_features(
        [ip], ip_scope_metadata={ip: ("private", False)}, vt_enabled=True,
        vt_reports={ip: report}, vt_live_lookup_ips=set(), vt_cache_only_ips=set(),
        geoip_reader=None, local_dns_context={}, misp_ip_context={},
    )
    assert {key: features[ip][key] for key in ("csp", "csp_label", "csp_major")} == {
        "csp": "relationship", "csp_label": "Relationship", "csp_major": True,
    }
    assert seen == [("ip", "AWS"), ("relationship", "AWS")]


def test_restricted_evidence_preserves_shallow_copies_identity_and_order():
    from http_api import relationship_handlers as rh

    class Evidence(dict):
        pass

    nested = {"labels": ["keep"]}
    mapping = UserDict({"type": "shared_misp_event", "value": "mapping unchanged"})
    non_dict_list = ["unchanged"]
    source = [
        {"type": "shared_misp_event", "value": "event", "nested": nested, "score": 25},
        {"type": "unrelated", "value": nested},
        Evidence(type="shared_misp_campaign", nested=nested),
        mapping, None, "text", 7, non_dict_list,
        {"type": "SHARED_MISP_EVENT", "value": "case unchanged"},
        {"value": "missing type"},
    ]
    before = deepcopy(source)
    output = rh._restricted_evidence(iter(source))
    assert output == [
        {"type": "shared_misp_event", "value": "[restricted]", "nested": nested, "score": 25},
        {"type": "unrelated", "value": nested},
        {"type": "shared_misp_campaign", "nested": nested, "value": "[restricted]"},
        mapping, None, "text", 7, non_dict_list,
        {"type": "SHARED_MISP_EVENT", "value": "case unchanged"},
        {"value": "missing type"},
    ]
    assert source == before
    for original, projected in zip(source, output):
        if isinstance(original, dict):
            assert type(projected) is dict
            assert projected is not original
            expected_keys = list(original)
            if original.get("type") == "shared_misp_campaign":
                expected_keys.append("value")
            assert list(projected) == expected_keys
        else:
            assert projected is original
    assert output[0]["nested"] is nested
    assert output[1]["value"] is nested
    assert output[2]["nested"] is nested
    assert rh._restricted_evidence(source) is not output


def test_restricted_evidence_empty_iterables_are_fresh():
    from http_api import relationship_handlers as rh

    source = []
    first = rh._restricted_evidence(source)
    second = rh._restricted_evidence(())
    assert first == second == []
    assert first is not source
    assert first is not second


@pytest.mark.parametrize("restricted", [False, True])
@pytest.mark.parametrize("evidence_kind", ["items", "empty", "null"])
def test_restricted_evidence_calls_stay_inside_gate_and_in_order(monkeypatch, restricted, evidence_kind):
    from http_api import relationship_handlers as rh

    # Real candidate/scoring admission; replace only the evidence being projected.
    ips = ["192.0.2.1", "192.0.2.2"]
    nested = {"retained": []}
    pair_evidence = [{"type": "shared_misp_event", "value": "pair", "nested": nested}]
    assessment_evidence = [{"type": "shared_misp_campaign", "value": "assessment", "nested": nested}]
    if evidence_kind == "empty":
        pair_evidence, assessment_evidence = [], []
    elif evidence_kind == "null":
        pair_evidence = assessment_evidence = None
    assessment = {
        "evidence": assessment_evidence, "independent_source_count": 0,
        "verdict": "insufficient_evidence", "evidence_score": 0,
    }
    monkeypatch.setattr(rh.PairScorer, "describe", lambda self, a, b: (17, pair_evidence))
    monkeypatch.setattr(rh, "_build_pair_assessment", lambda evidence: assessment)
    monkeypatch.setattr(rh, "_load_geoip_reader", lambda path: None)
    monkeypatch.setattr(rh, "redact_misp_context_for_export", lambda context: {"context_redacted": restricted})
    monkeypatch.setattr(rh, "_build_relationship_insights", lambda payload: {})
    monkeypatch.setattr(rh, "_build_relationship_graph", lambda pairs, clusters, features: {"pairs": pairs})
    helper = rh._restricted_evidence
    calls = []
    outputs = []

    def second(items):
        calls.append(("assessment", items))
        result = helper(items)
        outputs.append(result)
        return result

    def first(items):
        calls.append(("pair", items))
        monkeypatch.setattr(rh, "_restricted_evidence", second)
        result = helper(items)
        outputs.append(result)
        return result

    monkeypatch.setattr(rh, "_restricted_evidence", first)
    handler = rh._CapturingRelationshipHandler({
        "ips": ips, "include_vt": False, "min_score": 0, "pair_gate_enabled": False,
    })
    rh.handle_ip_relationship_analysis(
        handler, trusted_misp_context={},
        trusted_local_dns_context={ip: {"domains": ["shared.example"]} for ip in ips},
    )
    assert handler.status_code == 200
    assert len(handler.response["pairs"]) == 1
    pair = handler.response["pairs"][0]
    assert pair["score"] == 17
    assert handler.response["graph"]["pairs"] is handler.response["pairs"]
    if restricted:
        assert [label for label, _ in calls] == ["pair", "assessment"]
        assert calls[0][1] == (pair_evidence or [])
        assert calls[1][1] == (assessment_evidence or [])
        assert pair["evidence"] is outputs[0]
        assert pair["assessment"]["evidence"] is outputs[1]
        assert pair["assessment"] is not assessment
        assert pair["assessment"]["confidence"] is assessment["confidence"]
        assert all("misp" not in feature for feature in handler.response["ip_features"].values())
        if evidence_kind == "items":
            assert calls[0][1] is pair_evidence
            assert calls[1][1] is assessment_evidence
            assert outputs[0][0]["value"] == outputs[1][0]["value"] == "[restricted]"
            assert outputs[0][0]["nested"] is outputs[1][0]["nested"] is nested
        else:
            assert outputs == [[], []]
            assert outputs[0] is not outputs[1]
    else:
        assert calls == []
        assert pair["evidence"] is pair_evidence
        assert pair["assessment"] is assessment
        assert all("misp" in feature for feature in handler.response["ip_features"].values())
    assert assessment["evidence"] is assessment_evidence
    if evidence_kind == "items":
        assert pair_evidence is not None
        assert assessment_evidence is not None
        assert pair_evidence[0]["value"] == "pair"
        assert assessment_evidence[0]["value"] == "assessment"
