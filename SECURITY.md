# Security Policy

## Scope & Safety Model

`wallet-guard` is strictly **read-only**:
- It never accepts, stores, or signs with private keys or seed phrases.
- It never constructs or broadcasts blockchain transactions.
- Every scanner report exposes `incomplete` and `failed_queries` so partial RPC failures are never silently presented as a clean check.

## Reporting a Vulnerability

If you discover a security bug (such as a false-negative bypass in token impersonation detection, Token-2022 extension parsing, ERC-20 allowance decoding, or HTTP header handling in `x402.py`), please open a [GitHub Security Advisory](https://github.com/MFTTT11/wallet-guard/security/advisories/new) or file an issue with a minimal offline reproduction fixture.
