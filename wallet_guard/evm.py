"""EVM checks: ERC-20 approvals, ERC-721/1155 ApprovalForAll operators, and token spoofing."""
from __future__ import annotations

import re
import unicodedata

from . import rpc

APPROVAL_TOPIC = '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925'  # Approval(address,address,uint256)
APPROVAL_FOR_ALL_TOPIC = '0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31'  # ApprovalForAll(address,address,bool)
UNLIMITED = 2 ** 255
ADDRESS = re.compile(r'0x[0-9a-fA-F]{40}\Z')
_INVISIBLE_RE = re.compile(r'[\u200b-\u200f\u202a-\u202e\u2060\ufeff]')
_CONFUSABLES = str.maketrans({
    '\u0410': 'A', '\u0430': 'a', '\u0412': 'B', '\u0421': 'C', '\u0441': 'c',
    '\u0415': 'E', '\u0435': 'e', '\u041d': 'H', '\u0406': 'I', '\u0456': 'i',
    '\u0408': 'J', '\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u043e': 'o',
    '\u0420': 'P', '\u0440': 'p', '\u0405': 'S', '\u0455': 's', '\u0422': 'T',
    '\u0425': 'X', '\u0445': 'x', '\u0423': 'Y', '\u0443': 'y',
    '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H',
    '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O',
    '\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X',
})

# Canonical addresses of widely impersonated tokens (lower case).
CANONICAL = {
    'ethereum': {'USDC': '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', 'USDT': '0xdac17f958d2ee523a2206206994597c13d831ec7',
                 'DAI': '0x6b175474e89094c44da98b954eedeac495271d0f', 'WETH': '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2'},
    'base': {'USDC': '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', 'WETH': '0x4200000000000000000000000000000000000006',
             'DAI': '0x50c5725949a6f0c72e6c4a641f24049a917db0cb'},
    'arbitrum': {'USDC': '0xaf88d065e77c8cc2239327c5edb3a432268e5831', 'USDT': '0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9',
                 'WETH': '0x82af49447d8a07e3bd95bd0d56f35241523fbab1', 'DAI': '0xda10009cbd5d07dd0cecc66161fc93d7c9000da1'},
    'optimism': {'USDC': '0x0b2c639c533813f4aa9d7837caf62653d097ff85', 'USDT': '0x94b008aa00579c1307b0ef2c499ad98a8ce58e58',
                 'WETH': '0x4200000000000000000000000000000000000006', 'DAI': '0xda10009cbd5d07dd0cecc66161fc93d7c9000da1'},
    'polygon': {'USDC': '0x3c499c542cef5e3811e1192ce70d8cc03d5c3359', 'USDT': '0xc2132d05d31c914a87c6611c10748aeb04b58e8f',
                'WETH': '0x7ceb23fd6bc0add59e62ac25578270cff1b9f619', 'DAI': '0x8f3cf7ad23cd3cadbd9735aff958023239c6a063'},
}


def _addr(value):
    if not isinstance(value, str) or not ADDRESS.fullmatch(value):
        raise ValueError('invalid EVM address')
    return value.lower()


def _topic(address):
    return '0x' + '0' * 24 + _addr(address)[2:]


def _decode_string(hexdata):
    data = bytes.fromhex(str(hexdata)[2:])
    if len(data) == 32:  # bytes32 names (old tokens)
        return data.rstrip(b'\0').decode('utf-8', 'replace')
    if len(data) < 64:
        return ''
    length = int.from_bytes(data[32:64], 'big')
    return data[64:64 + length].decode('utf-8', 'replace')


def _validate_range(from_block, to_block, step):
    if from_block < 0 or to_block < from_block or to_block - from_block > 2_000_000:
        raise ValueError('block range must be non-negative, ascending, and at most 2,000,000 blocks')
    if step <= 0:
        raise ValueError('step must be a positive integer')


def resolve_block_range(chain, from_block=None, to_block=None, last_blocks=None, call=rpc.call, url=None):
    """Resolve either explicit [from_block, to_block] or rolling [latest - last_blocks, latest]."""
    if last_blocks is not None:
        if from_block is not None or to_block is not None:
            raise ValueError('specify either --last-blocks or --from-block/--to-block, not both')
        if last_blocks < 0 or last_blocks > 2_000_000:
            raise ValueError('last_blocks must be between 0 and 2,000,000')
        latest = int(call(url or rpc.EVM_RPC[chain], 'eth_blockNumber', []), 16)
        return max(0, latest - last_blocks), latest
    if from_block is None or to_block is None:
        raise ValueError('either --last-blocks or both --from-block and --to-block are required')
    return from_block, to_block


def token_info(chain, token, call=rpc.call, url=None):
    url = url or rpc.EVM_RPC[chain]
    token = _addr(token)
    code = call(url, 'eth_getCode', [token, 'latest'])
    info = {'token': token, 'chain': chain, 'has_code': code not in (None, '0x', '0x0')}
    for field, selector in (('name', '0x06fdde03'), ('symbol', '0x95d89b41')):
        try:
            info[field] = _decode_string(call(url, 'eth_call', [{'to': token, 'data': selector}, 'latest']))
        except (rpc.RpcError, ValueError):
            info[field] = None
    info['flags'] = impersonation_flags(chain, token, info.get('symbol'), info.get('name'))
    if not info['has_code']:
        info['flags'].append('no contract code at this address')
    return info


def impersonation_flags(chain, token, symbol, name=None):
    flags = []
    canon = CANONICAL.get(chain, {})
    raw_sym = str(symbol or '')
    raw_name = str(name or '')
    if _INVISIBLE_RE.search(raw_sym) or _INVISIBLE_RE.search(raw_name):
        flags.append('name or symbol contains invisible Unicode characters (spoofing risk)')
    raw_norm = re.sub(r'[^A-Z0-9]', '', raw_sym.upper())
    folded = unicodedata.normalize('NFKC', _INVISIBLE_RE.sub('', raw_sym)).translate(_CONFUSABLES)
    folded_norm = re.sub(r'[^A-Z0-9]', '', folded.upper())
    if folded_norm in canon and canon[folded_norm] != token.lower():
        if folded_norm != raw_norm:
            flags.append(f'homoglyph symbol {raw_sym!r} mimics {folded_norm} but is not the canonical {folded_norm} address on {chain} ({canon[folded_norm]})')
        else:
            flags.append(f'symbol {raw_norm} but not the canonical {raw_norm} address on {chain} ({canon[raw_norm]})')
    text = f'{raw_sym} {raw_name}'.lower()
    if re.search(r'https?://|www\.|\.com|\.io|claim|airdrop|visit|reward', text):
        flags.append('name or symbol advertises a link or claim (common scam pattern)')
    return flags


def approvals(chain, owner, from_block, to_block, step=2000, call=rpc.call, url=None):
    """Current non-zero allowances granted by owner in the block range, with risk flags.

    Every failed RPC query is listed; when any query fails the report says
    incomplete: true, because a partial scan must never read as "safe".
    """
    url = url or rpc.EVM_RPC[chain]
    owner = _addr(owner)
    _validate_range(from_block, to_block, step)
    pairs, failed = set(), []
    for start in range(from_block, to_block + 1, step):
        end = min(start + step - 1, to_block)
        try:
            logs = call(url, 'eth_getLogs', [{'fromBlock': hex(start), 'toBlock': hex(end),
                                              'topics': [APPROVAL_TOPIC, _topic(owner)]}])
        except (rpc.RpcError, OSError, ValueError) as exc:
            failed.append({'query': 'eth_getLogs', 'blocks': [start, end], 'error': f'{type(exc).__name__}: {exc}'[:160]})
            continue
        for log in logs or []:
            topics = log.get('topics') or []
            if len(topics) >= 3:
                pairs.add((log['address'].lower(), '0x' + topics[2][-40:].lower()))
    found = []
    for token, spender in sorted(pairs):
        data = '0xdd62ed3e' + owner[2:].rjust(64, '0') + spender[2:].rjust(64, '0')
        try:
            allowance = int(call(url, 'eth_call', [{'to': token, 'data': data}, 'latest']), 16)
        except (rpc.RpcError, OSError, ValueError, TypeError) as exc:
            failed.append({'query': 'allowance', 'token': token, 'spender': spender, 'error': f'{type(exc).__name__}: {exc}'[:160]})
            continue
        if allowance == 0:
            continue
        flags = []
        if allowance >= UNLIMITED:
            flags.append('unlimited allowance')
        try:
            code = call(url, 'eth_getCode', [spender, 'latest'])
            if code in (None, '0x', '0x0'):
                flags.append('spender has no contract code (EOA): it can move these tokens directly')
        except (rpc.RpcError, OSError, ValueError) as exc:
            failed.append({'query': 'eth_getCode', 'address': spender, 'error': f'{type(exc).__name__}: {exc}'[:160]})
            flags.append('spender code unknown (query failed)')
        found.append({'token': token, 'spender': spender, 'allowance': str(allowance), 'flags': flags})
    return {'chain': chain, 'owner': owner, 'scanned_block_range': [from_block, to_block],
            'incomplete': bool(failed), 'failed_queries': failed, 'approvals': found}


def nft_approvals(chain, owner, from_block, to_block, step=2000, call=rpc.call, url=None):
    """Active ERC-721 / ERC-1155 ApprovalForAll operators granted by owner in the block range."""
    url = url or rpc.EVM_RPC[chain]
    owner = _addr(owner)
    _validate_range(from_block, to_block, step)
    pairs, failed = set(), []
    for start in range(from_block, to_block + 1, step):
        end = min(start + step - 1, to_block)
        try:
            logs = call(url, 'eth_getLogs', [{'fromBlock': hex(start), 'toBlock': hex(end),
                                              'topics': [APPROVAL_FOR_ALL_TOPIC, _topic(owner)]}])
        except (rpc.RpcError, OSError, ValueError) as exc:
            failed.append({'query': 'eth_getLogs', 'blocks': [start, end], 'error': f'{type(exc).__name__}: {exc}'[:160]})
            continue
        for log in logs or []:
            topics = log.get('topics') or []
            if len(topics) >= 3:
                pairs.add((log['address'].lower(), '0x' + topics[2][-40:].lower()))
    found = []
    for collection, operator in sorted(pairs):
        data = '0xe985e9c5' + owner[2:].rjust(64, '0') + operator[2:].rjust(64, '0')
        try:
            raw = call(url, 'eth_call', [{'to': collection, 'data': data}, 'latest'])
            approved = int(raw, 16) != 0
        except (rpc.RpcError, OSError, ValueError, TypeError) as exc:
            failed.append({'query': 'isApprovedForAll', 'collection': collection, 'operator': operator, 'error': f'{type(exc).__name__}: {exc}'[:160]})
            continue
        if not approved:
            continue
        flags = ['operator approved for all tokens in collection (ApprovalForAll)']
        try:
            code = call(url, 'eth_getCode', [operator, 'latest'])
            if code in (None, '0x', '0x0'):
                flags.append('operator has no contract code (EOA): it can transfer all NFTs in this collection directly')
        except (rpc.RpcError, OSError, ValueError) as exc:
            failed.append({'query': 'eth_getCode', 'address': operator, 'error': f'{type(exc).__name__}: {exc}'[:160]})
            flags.append('operator code unknown (query failed)')
        found.append({'collection': collection, 'operator': operator, 'approved_for_all': True, 'flags': flags})
    return {'chain': chain, 'owner': owner, 'scanned_block_range': [from_block, to_block],
            'incomplete': bool(failed), 'failed_queries': failed, 'approvals': found}
