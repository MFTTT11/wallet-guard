"""Output formatters (Markdown and SARIF 2.1.0) for wallet-guard reports."""
from __future__ import annotations

from . import __version__

SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json'

_RULES = {
    'WG-INCOMPLETE-SCAN': ('Incomplete RPC scan', 'warning', 'One or more RPC queries failed; the report is partial and must not be treated as safe.'),
    'WG-EVM-UNLIMITED': ('Unlimited ERC-20 approval', 'error', 'Spender holds an effectively unlimited ERC-20 allowance (>= 2^255).'),
    'WG-EVM-EOA-SPENDER': ('EOA ERC-20 spender', 'error', 'Approved spender address has no contract code (EOA) and can transfer tokens directly.'),
    'WG-EVM-SPENDER-UNKNOWN': ('Unknown spender code', 'warning', 'Could not verify whether the approved spender is a contract or an EOA.'),
    'WG-EVM-NFT-APPROVAL-ALL': ('Active NFT ApprovalForAll operator', 'warning', 'An operator is approved to transfer all tokens in an ERC-721 or ERC-1155 collection.'),
    'WG-EVM-NFT-EOA-OPERATOR': ('EOA NFT ApprovalForAll operator', 'error', 'An externally owned account (EOA) has ApprovalForAll rights on an NFT collection.'),
    'WG-EVM-IMPERSONATION': ('Spoofed EVM token symbol', 'error', 'Token symbol matches a canonical asset at a non-canonical contract address.'),
    'WG-UNICODE-SPOOFING': ('Homoglyph or invisible Unicode spoofing', 'error', 'Token metadata uses invisible Unicode characters or homoglyph look-alikes to mimic a canonical symbol.'),
    'WG-EVM-SCAM-META': ('Suspicious token metadata', 'error', 'Token name or symbol advertises a phishing link, claim, or airdrop.'),
    'WG-EVM-NO-CODE': ('No contract code', 'warning', 'Target EVM token address has no deployed bytecode.'),
    'WG-SOL-DELEGATE': ('Active Solana token delegate', 'error', 'A delegate authority is set on a token account and may transfer tokens.'),
    'WG-SOL-FROZEN': ('Frozen Solana token account', 'warning', 'The token account is frozen by the mint authority.'),
    'WG-SOL-MINT-HIGH': ('High-risk Solana mint control', 'error', 'Token mint carries a high-risk Token-2022 extension, fee, or stablecoin impersonation flag.'),
    'WG-SOL-MINT-MEDIUM': ('Medium-risk Solana mint control', 'warning', 'Token mint carries a transfer hook, close/freeze authority, transfer fee, or pausable config.'),
    'WG-SOL-MINT-LOW': ('Low-risk Solana mint property', 'note', 'Token mint retains mint authority or is non-transferable.'),
}


def _evm_flag_rule(text: str) -> str:
    low = text.lower()
    if 'homoglyph' in low or 'invisible unicode' in low:
        return 'WG-UNICODE-SPOOFING'
    if 'unlimited' in low:
        return 'WG-EVM-UNLIMITED'
    if 'operator has no contract code (eoa)' in low:
        return 'WG-EVM-NFT-EOA-OPERATOR'
    if 'approvalforall' in low:
        return 'WG-EVM-NFT-APPROVAL-ALL'
    if 'no contract code (eoa)' in low:
        return 'WG-EVM-EOA-SPENDER'
    if 'code unknown' in low:
        return 'WG-EVM-SPENDER-UNKNOWN'
    if 'canonical' in low:
        return 'WG-EVM-IMPERSONATION'
    if 'link or claim' in low:
        return 'WG-EVM-SCAM-META'
    if 'no contract code' in low:
        return 'WG-EVM-NO-CODE'
    return 'WG-EVM-IMPERSONATION'


def _sol_flag_rule(flag: dict) -> str:
    code = flag.get('code', '')
    sev = flag.get('severity', 'medium')
    if code == 'unicode_spoofing':
        return 'WG-UNICODE-SPOOFING'
    if code == 'delegate':
        return 'WG-SOL-DELEGATE'
    if code == 'frozen':
        return 'WG-SOL-FROZEN'
    if sev == 'high':
        return 'WG-SOL-MINT-HIGH'
    if sev == 'low':
        return 'WG-SOL-MINT-LOW'
    return 'WG-SOL-MINT-MEDIUM'


def _sarif_findings(cmd: str, result: dict) -> list[tuple[str, str, str]]:
    """Return list of (rule_id, message, target_uri) tuples."""
    findings: list[tuple[str, str, str]] = []
    if result.get('incomplete'):
        for q in result.get('failed_queries', []):
            findings.append((
                'WG-INCOMPLETE-SCAN',
                f"RPC query {q.get('query', 'unknown')} failed: {q.get('error', 'unknown error')}",
                result.get('owner') or result.get('token') or 'rpc',
            ))
    if cmd == 'evm-approvals':
        chain = result.get('chain', 'evm')
        for row in result.get('approvals', []):
            uri = f"{chain}:{row.get('token')}:{row.get('spender')}"
            for flag_text in row.get('flags', []):
                findings.append((_evm_flag_rule(flag_text), f"{row.get('token')} -> {row.get('spender')}: {flag_text}", uri))
    elif cmd == 'evm-nft-approvals':
        chain = result.get('chain', 'evm')
        for row in result.get('approvals', []):
            uri = f"{chain}:{row.get('collection')}:{row.get('operator')}"
            for flag_text in row.get('flags', []):
                findings.append((_evm_flag_rule(flag_text), f"{row.get('collection')} -> {row.get('operator')}: {flag_text}", uri))
    elif cmd == 'evm-token':
        uri = f"{result.get('chain', 'evm')}:{result.get('token')}"
        for flag_text in result.get('flags', []):
            findings.append((_evm_flag_rule(flag_text), f"{result.get('token')}: {flag_text}", uri))
    elif cmd in ('solana-scan', 'solana-delegates'):
        for acc in result.get('accounts', []):
            uri = f"solana:{acc.get('account')}:{acc.get('mint')}"
            mint_flags = (acc.get('mint_report') or {}).get('flags') or []
            for f in acc.get('flags', []) + mint_flags:
                if f.get('severity') == 'expected':
                    continue
                findings.append((_sol_flag_rule(f), f"{acc.get('account')} ({acc.get('mint')}): {f.get('text')}", uri))
    elif cmd == 'solana-mint':
        uri = f"solana:{result.get('mint')}"
        for f in result.get('flags', []):
            if f.get('severity') == 'expected':
                continue
            findings.append((_sol_flag_rule(f), f"{result.get('mint')}: {f.get('text')}", uri))
    return findings


def to_sarif(cmd: str, result: dict) -> dict:
    """Convert a wallet-guard scan report into a SARIF 2.1.0 document."""
    raw = _sarif_findings(cmd, result)
    used_ids = sorted({rule_id for rule_id, _, _ in raw})
    rules = []
    for rid in used_ids:
        short, level, desc = _RULES[rid]
        rules.append({
            'id': rid,
            'shortDescription': {'text': short},
            'fullDescription': {'text': desc},
            'defaultConfiguration': {'level': level},
        })
    sarif_results = []
    for rid, message, uri in raw:
        _, level, _ = _RULES[rid]
        sarif_results.append({
            'ruleId': rid,
            'level': level,
            'message': {'text': message},
            'locations': [{
                'physicalLocation': {
                    'artifactLocation': {'uri': uri},
                },
            }],
        })
    return {
        '$schema': SARIF_SCHEMA,
        'version': '2.1.0',
        'runs': [{
            'tool': {
                'driver': {
                    'name': 'wallet-guard',
                    'version': __version__,
                    'informationUri': 'https://github.com/MFTTT11/wallet-guard',
                    'rules': rules,
                },
            },
            'results': sarif_results,
        }],
    }


def to_markdown(cmd: str, result: dict) -> str:
    """Render a compact Markdown summary suitable for GitHub Actions step summaries."""
    lines = [f"## wallet-guard (`{cmd}`)"]
    if result.get('incomplete'):
        lines.append('')
        lines.append('> **WARNING: INCOMPLETE SCAN** — one or more RPC queries failed; do not treat this result as clean.')
        lines.append('')
        for q in result.get('failed_queries', []):
            lines.append(f"- `{q.get('query')}`: {q.get('error')}")

    if cmd == 'evm-approvals':
        lo, hi = result.get('scanned_block_range', [None, None])
        lines.append(f"- **Chain:** `{result.get('chain')}` · **Owner:** `{result.get('owner')}` · **Blocks:** `{lo}..{hi}`")
        approvals = result.get('approvals', [])
        if not approvals:
            lines.append('- **Approvals found:** 0')
        else:
            lines.extend(['', '| Token | Spender | Allowance | Flags |', '|---|---|---|---|'])
            for row in approvals:
                flags = '; '.join(row.get('flags') or ['none'])
                lines.append(f"| `{row.get('token')}` | `{row.get('spender')}` | `{row.get('allowance')}` | {flags} |")
    elif cmd == 'evm-nft-approvals':
        lo, hi = result.get('scanned_block_range', [None, None])
        lines.append(f"- **Chain:** `{result.get('chain')}` · **Owner:** `{result.get('owner')}` · **Blocks:** `{lo}..{hi}`")
        approvals = result.get('approvals', [])
        if not approvals:
            lines.append('- **Active ApprovalForAll operators:** 0')
        else:
            lines.extend(['', '| Collection | Operator | Flags |', '|---|---|---|'])
            for row in approvals:
                flags = '; '.join(row.get('flags') or ['none'])
                lines.append(f"| `{row.get('collection')}` | `{row.get('operator')}` | {flags} |")
    elif cmd == 'evm-token':
        lines.append(f"- **Chain:** `{result.get('chain')}` · **Token:** `{result.get('token')}` · **Has code:** `{result.get('has_code')}`")
        lines.append(f"- **Symbol:** `{result.get('symbol')}` · **Name:** `{result.get('name')}`")
        flags = result.get('flags', [])
        if flags:
            lines.append('')
            for f in flags:
                lines.append(f"- **Flag:** {f}")
        else:
            lines.append('- **Flags:** none')
    elif cmd in ('solana-scan', 'solana-delegates'):
        counts = result.get('severity_counts') or {}
        lines.append(
            f"- **Owner:** `{result.get('owner')}` · **Accounts scanned:** `{result.get('token_accounts', 0)}` · "
            f"**High:** `{counts.get('high', 0)}` · **Medium:** `{counts.get('medium', 0)}` · **Low:** `{counts.get('low', 0)}`"
        )
        accounts = result.get('accounts', [])
        if accounts:
            lines.extend(['', '| Account | Mint | Amount | Findings |', '|---|---|---|---|'])
            for acc in accounts:
                mflags = (acc.get('mint_report') or {}).get('flags') or []
                all_f = [f"`{f['severity']}` {f['text']}" for f in acc.get('flags', []) + mflags]
                lines.append(f"| `{acc.get('account')}` | `{acc.get('mint')}` | `{acc.get('amount')}` | {'; '.join(all_f)} |")
        elif not result.get('incomplete'):
            lines.append('- **Status:** no delegates, risky mint controls, or look-alike stablecoins found.')
    elif cmd == 'solana-mint':
        lines.append(
            f"- **Mint:** `{result.get('mint')}` · **Program:** `{result.get('program')}` · "
            f"**Symbol:** `{result.get('symbol')}` · **Known:** `{result.get('known') or 'no'}`"
        )
        flags = result.get('flags', [])
        if flags:
            lines.append('')
            for f in flags:
                lines.append(f"- **`{f['severity']}`** (`{f['code']}`): {f['text']}")
        else:
            lines.append('- **Flags:** none')
    return '\n'.join(lines) + '\n'
