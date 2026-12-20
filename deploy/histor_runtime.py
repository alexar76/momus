"""Scoped HISTOR runtime adapter for MOMUS remaining on admin-vps (installed as /opt/momus-quality/histor_runtime.py).

The live image is read from the new host; sandbox credentials are read only from
the retained stopped source container. No fallback treats that cold image as live.
"""
import json
import math
import re
import ssl
import subprocess
import time
import urllib.request

RUNTIME_URL = 'https://histor.modelmarket.dev/.well-known/aicom-histor-runtime.json'
CONTAINER = 'histor-histor-1'  # the retained stopped copy on admin-vps that holds the sandbox credentials
# The HISTOR container whose image the record names: the original log, or log v2, which took histor.modelmarket.dev
# over on 2026-12-20 (aicom artifacts/histor-v2-takeover-2026-12-20; the host's histor-runtime-publish names it).
RUNTIME_CONTAINERS = ('histor-histor-1', 'histor-log-v2-log-1')
SANDBOX_NAMES = ('HISTOR_SANDBOX_URL', 'HISTOR_SANDBOX_CERT_SHA256', 'HISTOR_SANDBOX_TOKEN')
MAX_RESPONSE = 4096


class RuntimeUnavailable(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_runtime(payload, *, now=None):
    if not isinstance(payload, bytes) or len(payload) > MAX_RESPONSE:
        raise RuntimeUnavailable('HISTOR runtime response is oversized or invalid')
    try:
        value = json.loads(payload)
        if not isinstance(value, dict):
            raise ValueError
        stamp = value['capturedAt']
        if type(stamp) not in (int, float) or not math.isfinite(stamp):
            raise ValueError
        clock = time.time() if now is None else now
        if stamp < clock - 120 or stamp > clock + 30:
            raise ValueError
        if value.get('service') != 'histor' or value.get('container') not in RUNTIME_CONTAINERS:
            raise ValueError
        if value.get('running') is not True:
            raise ValueError
        image = value['imageDigest']
        if not isinstance(image, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            raise ValueError
    except (KeyError, TypeError, ValueError, UnicodeError, OverflowError):
        raise RuntimeUnavailable('HISTOR runtime metadata failed validation') from None
    return image


def live_image(*, opener=None, now=None):
    try:
        if opener is None:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                NoRedirect(),
            )
        request = urllib.request.Request(RUNTIME_URL, headers={
            'Accept': 'application/json', 'Cache-Control': 'no-cache',
            'User-Agent': 'histor-migration-runtime-reader/1',
        })
        with opener.open(request, timeout=10) as response:
            if response.status != 200 or response.geturl() != RUNTIME_URL:
                raise RuntimeUnavailable('HISTOR runtime endpoint is unavailable')
            if response.headers.get_content_type() != 'application/json':
                raise RuntimeUnavailable('HISTOR runtime response is not JSON')
            payload = response.read(MAX_RESPONSE + 1)
        return parse_runtime(payload, now=now)
    except RuntimeUnavailable:
        raise
    except Exception:
        # Network errors must not include response bodies or credential metadata.
        raise RuntimeUnavailable('HISTOR runtime endpoint could not be verified') from None


def cold_sandbox_credentials(*, runner=None):
    runner = subprocess.run if runner is None else runner
    template = '{"running":{{json .State.Running}},"status":{{json .State.Status}},"env":{{json .Config.Env}}}'
    try:
        result = runner(['docker', 'inspect', '--format', template, CONTAINER],
                        capture_output=True, text=True, timeout=20)
        if result.returncode:
            raise ValueError
        metadata = json.loads(result.stdout)
        if metadata.get('running') is not False or metadata.get('status') != 'exited':
            raise ValueError
        raw = metadata.get('env')
        if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
            raise ValueError
        values = dict(entry.split('=', 1) for entry in raw if '=' in entry)
        selected = {name: values.get(name, '') for name in SANDBOX_NAMES}
        if not all(selected.values()):
            raise ValueError
        return selected
    except Exception:
        raise RuntimeUnavailable('Stopped HISTOR sandbox credential snapshot is unavailable; output withheld') from None
