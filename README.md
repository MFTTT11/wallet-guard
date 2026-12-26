# wallet-guard

[![CI](https://github.com/MFTTT11/wallet-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/MFTTT11/wallet-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

Read-only safety checks for crypto wallets. Standard library only, no keys, no transactions.

**Try it in the browser (no install):** https://mfttt11.github.io/wallet-guard/ — a single zero-dependency static page that checks **Solana wallets** (SPL + Token-2022) and **EVM tokens / ERC-20 approvals** directly from your browser via JSON-RPC. Nothing is signed or sent anywhere else.

- **EVM ERC-20 & NFT approvals:** finds ERC-20 `Approval` allowances and ERC-721 / ERC-1155 `ApprovalForAll` operators across explicit block ranges or rolling `--last-blocks` windows, flagging unlimited allowances and EOA spenders/operators.
- **Fake & spoofed tokens:** flags non-canonical symbols (USDC, USDT, DAI, WETH), Cyrillic/Greek homoglyph and invisible Unicode spoofing, and phishing links/claims in token metadata.
- **Solana (SPL + Token-2022):** token-account delegates and frozen accounts; mint risks: PermanentDelegate, TransferHook, MintCloseAuthority, FreezeAuthority, MintAuthority, transfer fees, default-frozen accounts, pausable mints, and USDC / USDT / USDG / PYUSD look-alikes (including Unicode homoglyphs). Canonical regulated stablecoins (USDG and PYUSD carry a permanent delegate, a transfer hook and a close authority by design) are reported as `expected` issuer controls, not alarms.
- **CI / Code Scanning (SARIF 2.1.0 & Markdown):** export `--format sarif` for GitHub Code Scanning, `--format markdown` for pull request / step summaries, or run the reusable GitHub Action (`MFTTT11/wallet-guard@v0.6.0`) with built-in HTTP 429/5xx JSON-RPC retry backoff.
- **Paid API (optional, x402):** `serve` answers `402 Payment Required` with USDC payment requirements and runs the check after a facilitator verifies and settles the payment. **Status: optional module tested with simulated facilitator responses only. It is not a hosted service and has not processed a real payment.**

```bash
python3 -m pip install -e .
wallet-guard --version
python3 -m wallet_guard evm-approvals --chain base --owner 0xYourAddress --last-blocks 5000 --step 1000 --rpc-url https://your-rpc.example
python3 -m wallet_guard evm-nft-approvals --chain ethereum --owner 0xYourAddress --last-blocks 5000 --format markdown --fail-on-risk
python3 -m wallet_guard evm-token --chain ethereum --token 0xTokenAddress --format markdown --fail-on-risk
python3 -m wallet_guard solana-scan --owner YourSolanaAddress --format sarif --output wallet-guard.sarif --fail-on-risk
python3 -m wallet_guard solana-mint --mint 2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH
python3 -m wallet_guard serve --pay-to 0xYourAddress --price 0.01 --network base-sepolia
```

Pass `--fail-on-risk` in scripts or CI pipelines to exit with status code `2` whenever risk flags or incomplete RPC scans are reported (`0` when clean, `1` on invalid input or fatal RPC errors).

### GitHub Action & SARIF Code Scanning

Use the composite action on a schedule to monitor treasury wallets or verify token addresses in CI, writing Markdown summaries to `$GITHUB_STEP_SUMMARY` or uploading SARIF 2.1.0 alerts to GitHub Security:

```yaml
- name: Scan Base ERC-20 approvals (last 5,000 blocks)
  uses: MFTTT11/wallet-guard@v0.6.0
  with:
    command: evm-approvals
    chain: base
    address: ${{ vars.TREASURY_EVM_ADDRESS }}
    last-blocks: "5000"
    format: sarif
    output-file: wallet-guard.sarif
    fail-on-risk: "true"

- name: Upload SARIF report
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: wallet-guard.sarif
```

Every report says what was actually scanned. If any RPC query fails, `incomplete` is `true` and the failed queries are listed; an incomplete report is **not** a clean bill of health.

Example `evm-approvals` output (illustrative values):

```json
{
  "chain": "base",
  "owner": "0x1111111111111111111111111111111111111111",
  "scanned_block_range": [30000000, 30050000],
  "incomplete": true,
  "failed_queries": [
    {"query": "eth_getLogs", "blocks": [30018000, 30019999], "error": "RpcError: query returned more than 10000 results"}
  ],
  "approvals": [
    {"token": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "spender": "0x2222222222222222222222222222222222222222",
     "allowance": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
     "flags": ["unlimited allowance"]}
  ]
}
```

Re-run failed ranges with a smaller span or your own RPC before trusting the result.

Revoke risky approvals with your wallet or a revoke tool; wallet-guard only reports. Public RPC endpoints limit `eth_getLogs` ranges; use smaller ranges or your own RPC if a query fails.

Chains: ethereum, base, arbitrum, optimism, polygon, solana.

## Voluntary Open-Source Support & Self-Hosted Gateway

Voluntary non-custodial support for continuous open-source security research and scanner tooling. Voluntary contributions do not automatically grant a hosted SaaS subscription or API key; there is no hosted paid API server active.

- **EVM Support Address (Base / Arbitrum / Ethereum):** `0x80Be98bED7FB4478135525B47Dc1a181DD164646`
- **Solana Support Address (USDC / SOL):** `Ei7wdUkFQPs5kw843NA8kXsPw5qSbNRE3PcSAUoHw7Qb`

### Self-Hosted x402 Example & Local Verification

1. **Self-Hosted x402 Gateway:**
   Run the local x402 payment-gated microservice (optional module tested with simulated facilitator responses):
   ```bash
   python3 -m wallet_guard serve --pay-to 0x80Be98bED7FB4478135525B47Dc1a181DD164646 --price 0.01 --network base
   ```
   Without an `X-PAYMENT` header, requests return HTTP `402 Payment Required` detailing exact payment specs. With a valid payment settlement header from an x402 facilitator, the query executes and returns the audit result.

2. **Voluntary On-Chain Contributions:**
   Contributions (USDC, ETH, or SOL) sent to the non-custodial addresses above can be verified directly on block explorers (BaseScan, Arbiscan, Etherscan, or Solscan).

```bash
python3 -m unittest discover -s tests
```
