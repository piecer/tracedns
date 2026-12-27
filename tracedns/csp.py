"""Shared CSP classification for presentation projections."""


def classify_csp(as_owner):
    owner_txt = str(as_owner or '').strip()
    ltxt = owner_txt.lower()
    if not ltxt:
        return {'csp': 'other', 'csp_label': 'Other/Unknown', 'csp_major': False}

    csp_rules = [
        ('amazon', 'Amazon AWS', True, ('amazon', 'amazon.com', 'aws')),
        ('google', 'Google Cloud', True, ('google', 'gcp', 'google cloud')),
        ('microsoft', 'Microsoft Azure', True, ('microsoft', 'azure')),
        ('cloudflare', 'Cloudflare', True, ('cloudflare',)),
        ('oracle', 'Oracle Cloud', True, ('oracle', 'oci')),
        ('alibaba', 'Alibaba Cloud', True, ('alibaba', 'aliyun')),
        ('tencent', 'Tencent Cloud', True, ('tencent',)),
        ('akamai', 'Akamai/Linode', False, ('akamai', 'linode')),
        ('digitalocean', 'DigitalOcean', False, ('digitalocean',)),
        ('ovh', 'OVHcloud', False, ('ovh', 'ovhcloud')),
    ]
    for csp_id, label, major, needles in csp_rules:
        if any(n in ltxt for n in needles):
            return {'csp': csp_id, 'csp_label': label, 'csp_major': bool(major)}
    return {'csp': 'other', 'csp_label': 'Other/Unknown', 'csp_major': False}
