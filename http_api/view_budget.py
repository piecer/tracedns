"""Worker-owned view partitions. No mutable source or request references."""
from dataclasses import dataclass
import json


@dataclass(frozen=True)
class Part:
    data: dict
    size: int
    token: object
    version: int
    generated_at: float


@dataclass(frozen=True)
class Publication:
    parts: dict[str, Part]

    def select(self, kind, metadata, *, raw=False):
        part = self.parts.get(kind)
        if part is None:
            return None, metadata
        data = part.data
        if raw:
            detail = self.parts.get('raw')
            if detail is None or detail.version != part.version:
                return None, metadata
            data = {**data, 'results': {**data['results'], **detail.data}}
        if part.version != metadata['version']:
            metadata = dict(metadata, source_version=part.token, version=part.version,
                            generated_at=part.generated_at, stale=True, status='error',
                            error_code='view_too_large')
        return data, metadata


def partition(views, previous, limit, token, version, generated_at):
    """Charge the exact default-JSON data bytes, including keys and framing.

    Smallest lists first guarantees each one fits up to a quarter-share;
    unused bytes can serve larger lists and finally optional raw detail.
    Old parts never get a second budget or cross an epoch.
    """
    results = views['results']
    groups = {
        'results': {'results': {k: v for k, v in results.items() if k != 'results'},
                    'result_keys': views['result_keys']},
        'domains': {'domains': views['domains'], 'domain_prefix': views['domain_prefix']},
        'ips': {'ips': views['ips'], 'valid_ip_positions': views['valid_ip_positions']},
        'raw': {'results': results['results']},
    }
    # For default JSON the two braces around each single-key object cost
    # exactly as much as the comma and space between members of the union.
    sizes = {name: len(json.dumps({name: data}, ensure_ascii=True, allow_nan=False))
             for name, data in groups.items()}
    remaining = limit
    parts = {}
    for name in sorted(('results', 'domains', 'ips'), key=sizes.__getitem__):
        size = sizes[name]
        if size <= remaining:
            parts[name] = Part(groups[name], size, token, version, generated_at)
            remaining -= size
    prior = previous.parts if previous is not None else {}
    for name, part in sorted(prior.items(), key=lambda item: item[1].size):
        if name != 'raw' and name not in parts and part.size <= remaining:
            parts[name] = part
            remaining -= part.size
    # Detail is optional, even relative to retained lists. Only the selected
    # summary's generation can supply it, so never charge an unusable part.
    summary = parts.get('results')
    if summary is not None:
        raw = (Part(groups['raw'], sizes['raw'], token, version, generated_at)
               if summary.version == version else prior.get('raw'))
        if raw is not None and raw.version == summary.version and raw.size <= remaining:
            parts['raw'] = raw
    return Publication(parts)
