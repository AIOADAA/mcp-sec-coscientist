"""Optional aggregate-only review. No free-form response reaches a report."""

import json
import os
from urllib import request
from urllib.parse import urlsplit

PROVIDERS = {
    'nebius': ('https://api.studio.nebius.com/v1', 'NEBIUS_API_KEY'),
    'upstage': ('https://api.upstage.ai/v1', 'UPSTAGE_API_KEY'),
    'custom': ('', 'COSCIENTIST_API_KEY'),
}
CAP = 16384


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def endpoint(base):
    if not base.isascii() or '\\' in base or any(ord(c) <= 32 or ord(c) == 127 for c in base):
        raise ValueError
    url = urlsplit(base)
    if not url.hostname or url.username is not None or url.query or url.fragment or url.port == 0:
        raise ValueError
    if url.scheme != 'https' and not (url.scheme == 'http' and url.hostname in ('localhost', '127.0.0.1')):
        raise ValueError
    if any(c in base for c in '%?#'):
        raise ValueError
    return base.rstrip('/') + '/chat/completions'


def review(summary, mode='offline'):
    if mode == 'offline':
        return 'offline'
    try:
        base, variable = PROVIDERS[mode]
        key = os.environ[variable].strip()
        model = os.environ['COSCIENTIST_MODEL'].strip()
        if not key or not model or key in model:
            return 'offline'
        url = endpoint(base or os.environ['COSCIENTIST_API_BASE'])
        counts = {side: {k: summary[side][k] for k in ('TP', 'FP', 'TN', 'FN')}
                  for side in ('baseline', 'candidate')}
        if any(type(v) is not int or not 0 <= v <= 100000 for group in counts.values() for v in group.values()):
            return 'offline'
        prompt = 'Choose one metric for closer review. Return only F1, FPR or FNR. ' + json.dumps(counts)
        body = json.dumps(dict(model=model, messages=[dict(role='user', content=prompt)])).encode()
        if key.encode() in body:
            return 'offline'
        req = request.Request(url, body, {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'})
        client = request.build_opener(request.ProxyHandler({}), NoRedirect())
        with client.open(req, timeout=8) as response:
            raw = response.read(CAP + 1)
        if len(raw) <= CAP:
            choice = json.loads(raw)['choices'][0]['message']['content'].strip()
            if choice in ('F1', 'FPR', 'FNR'):
                return choice
    except Exception:
        return 'offline'
    return 'offline'
