"""Minimal JSON-RPC client with transient retry backoff (standard library only)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

EVM_RPC = {
    'ethereum': 'https://ethereum-rpc.publicnode.com',
    'base': 'https://mainnet.base.org',
    'arbitrum': 'https://arb1.arbitrum.io/rpc',
    'optimism': 'https://mainnet.optimism.io',
    'polygon': 'https://polygon-bor-rpc.publicnode.com',
}
SOLANA_RPC = 'https://api.mainnet-beta.solana.com'
RETRYABLE_HTTP = frozenset({429, 502, 503, 504})


class RpcError(Exception):
    pass


def call(url, method, params, timeout=20, retries=2, backoff=0.5, _sleep=time.sleep):
    from . import __version__

    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={'Content-Type': 'application/json', 'User-Agent': f'wallet-guard/{__version__}'},
    )
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read(20_000_001))
            break
        except urllib.error.HTTPError as exc:
            if exc.code in RETRYABLE_HTTP and attempt < retries:
                _sleep(backoff * (2 ** attempt))
                continue
            raise RpcError(f'HTTP {exc.code}: {exc.reason}') from exc
        except (urllib.error.URLError, TimeoutError):
            if attempt < retries:
                _sleep(backoff * (2 ** attempt))
                continue
            raise
    if not isinstance(data, dict):
        raise RpcError('unexpected non-object JSON-RPC response')
    if 'error' in data:
        raise RpcError(str(data['error'])[:200])
    return data.get('result')
